/*
 * Copyright 2025 The Ossfs Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "virtual_archive.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

namespace OssFileSystem {

namespace {

constexpr size_t kTarBlockSize = 512;

bool is_zero_block(const uint8_t *blk) {
  for (size_t i = 0; i < kTarBlockSize; ++i) {
    if (blk[i] != 0) return false;
  }
  return true;
}

uint64_t parse_tar_number(const uint8_t *field, size_t len) {
  if (len == 0) return 0;
  // GNU base-256 binary extension (high bit set).
  if ((field[0] & 0x80u) != 0) {
    uint64_t val = field[0] & 0x7Fu;
    for (size_t i = 1; i < len; ++i) {
      val = (val << 8) | field[i];
    }
    return val;
  }
  size_t i = 0;
  while (i < len && (field[i] == ' ' || field[i] == '\0')) ++i;
  uint64_t val = 0;
  while (i < len && field[i] >= '0' && field[i] <= '7') {
    val = (val << 3) | static_cast<uint64_t>(field[i] - '0');
    ++i;
  }
  return val;
}

bool verify_tar_checksum(const uint8_t *hdr) {
  const uint64_t stored = parse_tar_number(hdr + 148, 8);
  uint64_t unsigned_sum = 0;
  int64_t signed_sum = 0;
  for (size_t i = 0; i < kTarBlockSize; ++i) {
    uint8_t b = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : hdr[i];
    unsigned_sum += b;
    signed_sum += static_cast<int8_t>(b);
  }
  return stored == unsigned_sum ||
         (signed_sum >= 0 && stored == static_cast<uint64_t>(signed_sum));
}

std::string extract_cstr(const uint8_t *p, size_t max_len) {
  size_t n = 0;
  while (n < max_len && p[n] != '\0') ++n;
  return std::string(reinterpret_cast<const char *>(p), n);
}

void parse_pax_records(std::string_view payload, std::string *pax_path,
                       std::string *pax_linkpath, bool *has_size,
                       uint64_t *pax_size) {
  size_t pos = 0;
  while (pos < payload.size()) {
    size_t sp = payload.find(' ', pos);
    if (sp == std::string_view::npos) break;
    std::string len_s(payload.substr(pos, sp - pos));
    size_t rec_len = static_cast<size_t>(std::strtoull(len_s.c_str(), nullptr, 10));
    if (rec_len == 0 || pos + rec_len > payload.size() || rec_len <= (sp - pos) + 1) {
      break;
    }
    std::string_view kv = payload.substr(sp + 1, rec_len - (sp - pos) - 1);
    if (!kv.empty() && kv.back() == '\n') kv.remove_suffix(1);
    size_t eq = kv.find('=');
    if (eq != std::string_view::npos) {
      std::string_view k = kv.substr(0, eq);
      std::string_view v = kv.substr(eq + 1);
      if (k == "path" && pax_path) {
        *pax_path = std::string(v);
      } else if (k == "linkpath" && pax_linkpath) {
        *pax_linkpath = std::string(v);
      } else if (k == "size" && has_size && pax_size) {
        *pax_size = static_cast<uint64_t>(
            std::strtoull(std::string(v).c_str(), nullptr, 10));
        *has_size = true;
      }
    }
    pos += rec_len;
  }
}

void write_octal(uint8_t *dst, size_t width, uint64_t val) {
  char tmp[32];
  std::snprintf(tmp, sizeof(tmp), "%0*llo", static_cast<int>(width - 1),
                static_cast<unsigned long long>(val));
  std::memcpy(dst, tmp, width - 1);
  dst[width - 1] = '\0';
}

}  // namespace

std::string TarVirtualArchive::normalize_path(std::string_view raw) {
  std::vector<std::string> parts;
  size_t pos = 0;
  while (pos < raw.size()) {
    size_t sl = raw.find('/', pos);
    if (sl == std::string_view::npos) sl = raw.size();
    std::string_view seg = raw.substr(pos, sl - pos);
    pos = sl + 1;
    if (seg.empty() || seg == ".") continue;
    if (seg == "..") {
      if (!parts.empty()) parts.pop_back();
      continue;
    }
    parts.emplace_back(seg);
  }
  if (parts.empty()) return "/";
  std::string out;
  for (const auto &p : parts) {
    out.push_back('/');
    out.append(p);
  }
  return out;
}

void TarVirtualArchive::ensure_parent_dirs(const std::string &norm_path,
                                           uint64_t mtime) {
  if (norm_path == "/") return;
  size_t pos = 1;
  std::string parent = "/";
  while (true) {
    size_t sl = norm_path.find('/', pos);
    if (sl == std::string::npos) {
      std::string leaf = norm_path.substr(pos);
      auto &children = dir_children_[parent];
      if (std::find(children.begin(), children.end(), leaf) == children.end()) {
        children.push_back(std::move(leaf));
      }
      break;
    }
    std::string dir_name = norm_path.substr(pos, sl - pos);
    std::string cur = (parent == "/") ? ("/" + dir_name) : (parent + "/" + dir_name);
    if (entries_.find(cur) == entries_.end()) {
      Entry de;
      de.path = cur;
      de.mode = 0755;
      de.mtime = mtime;
      de.is_dir = true;
      entries_[cur] = std::move(de);
    }
    auto &children = dir_children_[parent];
    if (std::find(children.begin(), children.end(), dir_name) == children.end()) {
      children.push_back(std::move(dir_name));
    }
    parent = std::move(cur);
    pos = sl + 1;
  }
}

int TarVirtualArchive::open(ReadAtFn reader, uint64_t archive_size,
                            std::string *err_out) {
  if (!reader) {
    if (err_out) *err_out = "null reader";
    return -EINVAL;
  }
  reader_ = std::move(reader);
  archive_size_ = archive_size;
  entries_.clear();
  dir_children_.clear();
  open_ = false;

  Entry root;
  root.path = "/";
  root.mode = 0755;
  root.is_dir = true;
  entries_["/"] = root;
  dir_children_["/"] = {};

  uint64_t off = 0;
  uint8_t hdr[kTarBlockSize];
  std::string pending_long_name;
  std::string pending_long_link;
  std::string pax_path;
  std::string pax_link;
  bool pax_has_size = false;
  uint64_t pax_size = 0;

  while (off + kTarBlockSize <= archive_size_) {
    ssize_t rn = reader_(off, hdr, kTarBlockSize);
    if (rn != static_cast<ssize_t>(kTarBlockSize)) {
      if (err_out) *err_out = "short read on tar header";
      return -EIO;
    }
    if (is_zero_block(hdr)) {
      break;  // End-of-archive marker
    }
    if (!verify_tar_checksum(hdr)) {
      if (err_out) *err_out = "invalid tar header checksum at offset " +
                              std::to_string(off);
      return -EINVAL;
    }

    const uint64_t data_off = off + kTarBlockSize;
    uint64_t size = parse_tar_number(hdr + 124, 12);
    const uint32_t mode = static_cast<uint32_t>(parse_tar_number(hdr + 100, 8));
    const uint64_t mtime = parse_tar_number(hdr + 136, 12);
    const char typeflag = static_cast<char>(hdr[156]);
    const uint64_t padded =
        ((size + kTarBlockSize - 1) / kTarBlockSize) * kTarBlockSize;

    if (data_off + size > archive_size_) {
      if (err_out) *err_out = "truncated tar member payload";
      return -EINVAL;
    }

    // GNU LongLink ('L' = long path, 'K' = long symlink target)
    if (typeflag == 'L' || typeflag == 'K') {
      std::string ext(static_cast<size_t>(std::min<uint64_t>(size, 65536)),
                      '\0');
      if (!ext.empty()) {
        ssize_t er = reader_(data_off, ext.data(), ext.size());
        if (er != static_cast<ssize_t>(ext.size())) return -EIO;
        while (!ext.empty() && ext.back() == '\0') ext.pop_back();
      }
      if (typeflag == 'L') pending_long_name = std::move(ext);
      if (typeflag == 'K') pending_long_link = std::move(ext);
      off = data_off + padded;
      continue;
    }

    // PAX extended header ('x')
    if (typeflag == 'x') {
      std::string pax_buf(static_cast<size_t>(std::min<uint64_t>(size, 65536)),
                          '\0');
      if (!pax_buf.empty()) {
        ssize_t pr = reader_(data_off, pax_buf.data(), pax_buf.size());
        if (pr != static_cast<ssize_t>(pax_buf.size())) return -EIO;
        parse_pax_records(pax_buf, &pax_path, &pax_link, &pax_has_size,
                          &pax_size);
      }
      off = data_off + padded;
      continue;
    }
    if (typeflag == 'g') {
      off = data_off + padded;
      continue;
    }

    std::string raw_name;
    if (!pax_path.empty()) {
      raw_name = std::move(pax_path);
    } else if (!pending_long_name.empty()) {
      raw_name = std::move(pending_long_name);
    } else {
      std::string pfx = extract_cstr(hdr + 345, 155);
      std::string nm = extract_cstr(hdr + 0, 100);
      raw_name = pfx.empty() ? std::move(nm) : (pfx + "/" + nm);
    }
    std::string linkname;
    if (!pax_link.empty()) {
      linkname = std::move(pax_link);
    } else if (!pending_long_link.empty()) {
      linkname = std::move(pending_long_link);
    } else {
      linkname = extract_cstr(hdr + 157, 100);
    }
    if (pax_has_size) size = pax_size;

    pending_long_name.clear();
    pending_long_link.clear();
    pax_path.clear();
    pax_link.clear();
    pax_has_size = false;
    pax_size = 0;

    const std::string norm = normalize_path(raw_name);
    const bool is_dir =
        (typeflag == '5') || (!raw_name.empty() && raw_name.back() == '/');
    const bool is_symlink = (typeflag == '2');

    if (norm != "/") {
      Entry ent;
      ent.path = norm;
      ent.data_offset = data_off;
      ent.size = is_dir ? 0 : size;
      ent.mode = mode;
      ent.mtime = mtime;
      ent.is_dir = is_dir;
      ent.is_symlink = is_symlink;
      ent.linkname = std::move(linkname);
      entries_[norm] = std::move(ent);
      if (is_dir && dir_children_.find(norm) == dir_children_.end()) {
        dir_children_[norm] = {};
      }
      ensure_parent_dirs(norm, mtime);
    }

    const uint64_t next_padded =
        ((size + kTarBlockSize - 1) / kTarBlockSize) * kTarBlockSize;
    off = data_off + next_padded;
  }

  open_ = true;
  return 0;
}

int TarVirtualArchive::open_local_file(const std::string &local_path,
                                       std::string *err_out) {
  int fd = ::open(local_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    if (err_out) *err_out = std::strerror(errno);
    return -errno;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int err = -errno;
    ::close(fd);
    return err;
  }
  auto fd_holder = std::shared_ptr<int>(new int(fd), [](int *p) {
    if (p) {
      if (*p >= 0) ::close(*p);
      delete p;
    }
  });
  return open(
      [fd_holder](uint64_t off, void *dst, size_t len) -> ssize_t {
        size_t done = 0;
        char *out = static_cast<char *>(dst);
        while (done < len) {
          ssize_t n = ::pread(*fd_holder, out + done, len - done,
                              static_cast<off_t>(off + done));
          if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
          }
          if (n == 0) break;
          done += static_cast<size_t>(n);
        }
        return static_cast<ssize_t>(done);
      },
      static_cast<uint64_t>(st.st_size), err_out);
}

int TarVirtualArchive::stat(std::string_view path, Entry *out) const {
  if (!open_) return -EINVAL;
  const std::string norm = normalize_path(path);
  auto it = entries_.find(norm);
  if (it == entries_.end()) return -ENOENT;
  if (out) *out = it->second;
  return 0;
}

int TarVirtualArchive::listdir(std::string_view dir_path,
                               std::vector<std::string> *names_out) const {
  if (!open_ || !names_out) return -EINVAL;
  const std::string norm = normalize_path(dir_path);
  auto eit = entries_.find(norm);
  if (eit == entries_.end()) return -ENOENT;
  if (!eit->second.is_dir) return -ENOTDIR;
  auto cit = dir_children_.find(norm);
  if (cit != dir_children_.end()) {
    *names_out = cit->second;
  } else {
    names_out->clear();
  }
  return 0;
}

ssize_t TarVirtualArchive::read_file(std::string_view path, uint64_t offset,
                                     void *dst, size_t len) const {
  if (!open_ || (!dst && len > 0)) return -EINVAL;
  const std::string norm = normalize_path(path);
  auto it = entries_.find(norm);
  if (it == entries_.end()) return -ENOENT;
  const auto &ent = it->second;
  if (ent.is_dir) return -EISDIR;
  if (offset >= ent.size || len == 0) return 0;
  const size_t want =
      std::min<size_t>(len, static_cast<size_t>(ent.size - offset));
  return reader_(ent.data_offset + offset, dst, want);
}

// ==================== TarBuilder ====================

void TarBuilder::append_header(std::string_view name, uint64_t size,
                               char typeflag, uint32_t mode, uint64_t mtime,
                               std::string_view linkname) {
  if (name.size() > 100 && typeflag != 'L') {
    std::string long_payload(name);
    long_payload.push_back('\0');
    append_header("././@LongLink", long_payload.size(), 'L', 0644, mtime, {});
    buf_.append(long_payload);
    size_t rem = long_payload.size() % kTarBlockSize;
    if (rem != 0) buf_.append(kTarBlockSize - rem, '\0');
  }

  uint8_t hdr[kTarBlockSize];
  std::memset(hdr, 0, sizeof(hdr));
  std::memcpy(hdr + 0, name.data(), std::min<size_t>(name.size(), 100));
  write_octal(hdr + 100, 8, mode);
  write_octal(hdr + 108, 8, 0);
  write_octal(hdr + 116, 8, 0);
  write_octal(hdr + 124, 12, size);
  write_octal(hdr + 136, 12, mtime);
  std::memset(hdr + 148, ' ', 8);
  hdr[156] = static_cast<uint8_t>(typeflag);
  if (!linkname.empty()) {
    std::memcpy(hdr + 157, linkname.data(),
                std::min<size_t>(linkname.size(), 100));
  }
  std::memcpy(hdr + 257, "ustar", 6);
  std::memcpy(hdr + 263, "00", 2);

  uint64_t csum = 0;
  for (size_t i = 0; i < kTarBlockSize; ++i) csum += hdr[i];
  char cs_str[16];
  std::snprintf(cs_str, sizeof(cs_str), "%06llo",
                static_cast<unsigned long long>(csum));
  std::memcpy(hdr + 148, cs_str, 6);
  hdr[154] = '\0';
  hdr[155] = ' ';

  buf_.append(reinterpret_cast<const char *>(hdr), kTarBlockSize);
}

void TarBuilder::add_dir(std::string_view path, uint32_t mode, uint64_t mtime) {
  std::string p(path);
  while (!p.empty() && p.front() == '/') p.erase(p.begin());
  if (!p.empty() && p.back() != '/') p.push_back('/');
  append_header(p, 0, '5', mode, mtime, {});
}

void TarBuilder::add_file(std::string_view path, std::string_view data,
                          uint32_t mode, uint64_t mtime) {
  std::string p(path);
  while (!p.empty() && p.front() == '/') p.erase(p.begin());
  append_header(p, data.size(), '0', mode, mtime, {});
  if (!data.empty()) {
    buf_.append(data.data(), data.size());
    size_t rem = data.size() % kTarBlockSize;
    if (rem != 0) buf_.append(kTarBlockSize - rem, '\0');
  }
}

void TarBuilder::add_symlink(std::string_view path, std::string_view target,
                             uint64_t mtime) {
  std::string p(path);
  while (!p.empty() && p.front() == '/') p.erase(p.begin());
  append_header(p, 0, '2', 0777, mtime, target);
}

std::string TarBuilder::finalize() {
  std::string out = buf_;
  out.append(2 * kTarBlockSize, '\0');
  return out;
}

}  // namespace OssFileSystem
