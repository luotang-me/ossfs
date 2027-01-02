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

#include "overlaybd_fuse_fs.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>

#include "common/fuse.h"

namespace OssFileSystem {
namespace overlaybd {

namespace {

// Minimal dependency-free JSON string field extractor for OverlayBD
// `config.v1.json` objects (handles standard `"lowers": [ { ... }, ... ]`).
std::string extract_json_string_field(std::string_view obj,
                                      std::string_view key) {
  std::string pat = "\"" + std::string(key) + "\"";
  size_t pos = obj.find(pat);
  while (pos != std::string_view::npos) {
    size_t i = pos + pat.size();
    while (i < obj.size() && std::isspace(static_cast<unsigned char>(obj[i]))) {
      ++i;
    }
    if (i < obj.size() && obj[i] == ':') {
      ++i;
      while (i < obj.size() &&
             std::isspace(static_cast<unsigned char>(obj[i]))) {
        ++i;
      }
      if (i < obj.size() && obj[i] == '"') {
        ++i;
        std::string out;
        while (i < obj.size() && obj[i] != '"') {
          if (obj[i] == '\\' && i + 1 < obj.size()) {
            ++i;
            out.push_back(obj[i]);
          } else {
            out.push_back(obj[i]);
          }
          ++i;
        }
        return out;
      }
    }
    pos = obj.find(pat, pos + pat.size());
  }
  return {};
}

uint64_t extract_json_u64_field(std::string_view obj, std::string_view key) {
  std::string pat = "\"" + std::string(key) + "\"";
  size_t pos = obj.find(pat);
  if (pos == std::string_view::npos) return 0;
  size_t i = pos + pat.size();
  while (i < obj.size() && std::isspace(static_cast<unsigned char>(obj[i]))) {
    ++i;
  }
  if (i >= obj.size() || obj[i] != ':') return 0;
  ++i;
  while (i < obj.size() && std::isspace(static_cast<unsigned char>(obj[i]))) {
    ++i;
  }
  uint64_t val = 0;
  while (i < obj.size() && std::isdigit(static_cast<unsigned char>(obj[i]))) {
    val = val * 10ULL + static_cast<uint64_t>(obj[i] - '0');
    ++i;
  }
  return val;
}

std::vector<std::string_view> extract_json_object_array(std::string_view text,
                                                        std::string_view key) {
  std::vector<std::string_view> objs;
  std::string pat = "\"" + std::string(key) + "\"";
  size_t pos = text.find(pat);
  if (pos == std::string_view::npos) return objs;
  size_t lb = text.find('[', pos + pat.size());
  if (lb == std::string_view::npos) return objs;

  size_t i = lb + 1;
  bool in_str = false;
  int depth = 0;
  size_t obj_start = std::string_view::npos;
  while (i < text.size()) {
    char c = text[i];
    if (in_str) {
      if (c == '\\' && i + 1 < text.size()) {
        i += 2;
        continue;
      }
      if (c == '"') in_str = false;
      ++i;
      continue;
    }
    if (c == '"') {
      in_str = true;
    } else if (c == '{') {
      if (depth == 0) obj_start = i;
      ++depth;
    } else if (c == '}') {
      if (depth > 0) --depth;
      if (depth == 0 && obj_start != std::string_view::npos) {
        objs.push_back(text.substr(obj_start, i - obj_start + 1));
        obj_start = std::string_view::npos;
      }
    } else if (c == ']' && depth == 0) {
      break;
    }
    ++i;
  }
  return objs;
}

std::shared_ptr<IBlockReader> open_single_blob(
    const OverlayBdImageSpec &spec, const std::string &path,
    const std::string &version, uint64_t explicit_size, std::string *err_out) {
  if (path.empty()) return nullptr;
  if (spec.tiered_cache) {
    uint64_t sz = explicit_size;
    std::string ver = version;
    if (sz == 0) {
      tiered_cache::TierReadContext sctx;
      if (spec.tiered_cache->stat_file(spec.tiered_scope, path, &sz, &ver,
                                       &sctx) != 0 ||
          sz == 0) {
        if (err_out) *err_out = "tiered cache stat_file failed for " + path;
        return nullptr;
      }
    }
    return std::make_shared<TieredCacheBlockReader>(
        spec.tiered_cache, spec.tiered_scope, path, ver, sz,
        spec.tiered_block_size);
  }
  return LocalFileBlockReader::open(path, err_out);
}

std::string resolve_layer_path(const std::string &dir,
                               const std::string &file) {
  if (file.empty()) return dir;
  if (dir.empty() || file[0] == '/') return file;
  if (dir.back() == '/') return dir + file;
  return dir + "/" + file;
}

}  // namespace

int parse_overlaybd_config_json(std::string_view json_text,
                                OverlayBdImageSpec *out,
                                std::string *err_out) {
  if (!out || json_text.empty()) {
    if (err_out) *err_out = "empty OverlayBD config JSON";
    return -EINVAL;
  }
  *out = OverlayBdImageSpec{};
  auto lower_objs = extract_json_object_array(json_text, "lowers");
  if (lower_objs.empty()) {
    if (err_out) *err_out = "no 'lowers' array found in OverlayBD config JSON";
    return -EINVAL;
  }
  for (auto obj : lower_objs) {
    OverlayBdLayerSpec ls;
    ls.dir = extract_json_string_field(obj, "dir");
    ls.file = extract_json_string_field(obj, "file");
    if (ls.file.empty() && !ls.dir.empty()) {
      ls.file = "layer.zfile";
    }
    ls.target_file = extract_json_string_field(obj, "targetFile");
    if (ls.target_file.empty()) {
      ls.target_file = extract_json_string_field(obj, "target_file");
    }
    ls.gzip_index = extract_json_string_field(obj, "gzipIndex");
    if (ls.gzip_index.empty()) {
      ls.gzip_index = extract_json_string_field(obj, "gzip_index");
    }
    ls.version = extract_json_string_field(obj, "digest");
    ls.file_size = extract_json_u64_field(obj, "size");
    ls.target_size = extract_json_u64_field(obj, "targetSize");
    ls.gzip_index_size = extract_json_u64_field(obj, "gzipIndexSize");
    if (ls.file.empty() && ls.dir.empty()) continue;
    out->lowers.push_back(std::move(ls));
  }
  if (out->lowers.empty()) {
    if (err_out) *err_out = "parsed zero valid lowers from OverlayBD config";
    return -EINVAL;
  }
  return 0;
}

std::shared_ptr<IReadOnlyImageFs> open_overlaybd_image(
    const OverlayBdImageSpec &spec, std::string *err_out) {
  if (spec.lowers.empty()) {
    if (err_out) *err_out = "OverlayBdImageSpec has no lower layers";
    return nullptr;
  }

  std::vector<LsmtLayerInput> lsmt_layers;
  lsmt_layers.reserve(spec.lowers.size());
  std::shared_ptr<IBlockReader> last_remote_tar;

  for (size_t i = 0; i < spec.lowers.size(); ++i) {
    const auto &ls = spec.lowers[i];
    const std::string lpath = resolve_layer_path(ls.dir, ls.file);
    std::string berr;
    auto blob =
        open_single_blob(spec, lpath, ls.version, ls.file_size, &berr);
    if (!blob) {
      if (err_out) *err_out = "failed to open lower[" + std::to_string(i) +
                              "] " + lpath + ": " + berr;
      return nullptr;
    }

    std::shared_ptr<IBlockReader> remote_reader;
    if (!ls.target_file.empty()) {
      const std::string tpath = resolve_layer_path(ls.dir, ls.target_file);
      auto tblob = open_single_blob(spec, tpath, {}, ls.target_size, &berr);
      if (!tblob) {
        if (err_out) *err_out = "failed to open TurboOCI targetFile " + tpath +
                                ": " + berr;
        return nullptr;
      }
      if (!ls.gzip_index.empty()) {
        const std::string ipath = resolve_layer_path(ls.dir, ls.gzip_index);
        auto iblob =
            open_single_blob(spec, ipath, {}, ls.gzip_index_size, &berr);
        if (!iblob) {
          if (err_out) *err_out = "failed to open TurboOCI gzipIndex " + ipath +
                                  ": " + berr;
          return nullptr;
        }
        remote_reader = GzIndexReader::open(tblob, iblob, &berr);
        if (!remote_reader) {
          if (err_out) *err_out = "GzIndexReader::open failed: " + berr;
          return nullptr;
        }
      } else {
        remote_reader = ZFileReader::maybe_unwrap(tblob,
                                                  spec.zfile_block_cache_entries,
                                                  &berr);
        if (!remote_reader) {
          if (err_out) *err_out = "targetFile unwrap failed: " + berr;
          return nullptr;
        }
      }
      last_remote_tar = remote_reader;
    }

    LsmtLayerInput inp;
    inp.layer_reader = std::move(blob);
    inp.remote_data_reader = std::move(remote_reader);
    lsmt_layers.push_back(std::move(inp));
  }

  ImageOpenOptions img_opts;
  img_opts.turbo_oci_tar_reader = last_remote_tar;
  for (const auto &ed : spec.extra_devices) {
    const std::string epath = resolve_layer_path(ed.dir, ed.file);
    std::string eerr;
    auto eblob = open_single_blob(spec, epath, ed.version, ed.file_size, &eerr);
    if (!eblob) {
      if (err_out) *err_out = "failed to open extra_device " + epath + ": " + eerr;
      return nullptr;
    }
    eblob = ZFileReader::maybe_unwrap(eblob, spec.zfile_block_cache_entries,
                                      &eerr);
    if (!eblob) {
      if (err_out) *err_out = "extra_device unwrap failed: " + eerr;
      return nullptr;
    }
    img_opts.extra_devices.push_back(std::move(eblob));
  }

  // If multiple layers are provided, OR if the single layer is LSMT (raw or
  // ZFile-compressed), open via LsmtStackReader. Otherwise open directly as a
  // single raw/ZFile Ext4 or EROFS image!
  std::shared_ptr<IBlockReader> block_dev;
  if (lsmt_layers.size() > 1) {
    block_dev = LsmtStackReader::open(lsmt_layers, err_out);
    if (!block_dev) return nullptr;
  } else {
    std::string zerr;
    auto unwrapped = ZFileReader::maybe_unwrap(
        lsmt_layers[0].layer_reader, spec.zfile_block_cache_entries, &zerr);
    if (!unwrapped) {
      if (err_out) *err_out = "ZFile unwrap failed: " + zerr;
      return nullptr;
    }
    if (LsmtStackReader::is_lsmt(*unwrapped)) {
      LsmtLayerInput one;
      one.layer_reader = std::move(unwrapped);
      one.remote_data_reader = lsmt_layers[0].remote_data_reader;
      block_dev = LsmtStackReader::open({one}, err_out);
      if (!block_dev) return nullptr;
    } else {
      block_dev = std::move(unwrapped);
    }
  }

  return open_image_fs(std::move(block_dev), img_opts, err_out);
}

// ==================== OverlayBdFuseFs ====================

OverlayBdFuseFs::OverlayBdFuseFs(std::shared_ptr<IReadOnlyImageFs> image_fs,
                                 size_t dir_cache_max_entries)
    : image_(std::move(image_fs)),
      root_img_ino_(image_ ? image_->root_ino() : 0),
      cache_max_(dir_cache_max_entries) {}

uint64_t OverlayBdFuseFs::to_wire_ino(uint64_t img_ino) const {
  if (img_ino == root_img_ino_) return kFuseRootNodeId;
  if (img_ino == kFuseRootNodeId) return kEscapedIno1;
  return img_ino;
}

uint64_t OverlayBdFuseFs::to_img_ino(uint64_t wire_ino) const {
  if (wire_ino == kFuseRootNodeId) return root_img_ino_;
  if (wire_ino == kEscapedIno1) return kFuseRootNodeId;
  return wire_ino;
}

int OverlayBdFuseFs::cached_getattr(uint64_t img_ino,
                                    struct stat *st_out) const {
  if (!image_ || !st_out) return -EINVAL;
  {
    std::lock_guard<std::mutex> lk(cache_mu_);
    auto it = attr_cache_.find(img_ino);
    if (it != attr_cache_.end()) {
      *st_out = it->second;
      return 0;
    }
  }
  struct stat st {};
  int rc = image_->getattr(img_ino, &st);
  if (rc != 0) return rc;
  st.st_ino = to_wire_ino(img_ino);
  {
    std::lock_guard<std::mutex> lk(cache_mu_);
    if (attr_cache_.size() >= cache_max_) attr_cache_.clear();
    attr_cache_[img_ino] = st;
  }
  *st_out = st;
  return 0;
}

int OverlayBdFuseFs::cached_readdir(uint64_t img_ino,
                                    std::vector<ImageDirent> *out) const {
  if (!image_ || !out) return -EINVAL;
  {
    std::lock_guard<std::mutex> lk(cache_mu_);
    auto it = dir_cache_.find(img_ino);
    if (it != dir_cache_.end()) {
      *out = it->second;
      return 0;
    }
  }
  std::vector<ImageDirent> ents;
  int rc = image_->readdir(img_ino, &ents);
  if (rc != 0) return rc;
  {
    std::lock_guard<std::mutex> lk(cache_mu_);
    if (dir_cache_.size() >= cache_max_) dir_cache_.clear();
    dir_cache_[img_ino] = ents;
  }
  *out = std::move(ents);
  return 0;
}

int OverlayBdFuseFs::resolve_path(std::string_view abs_path,
                                  uint64_t *nodeid_out,
                                  struct stat *st_out) const {
  if (!image_) return -ENOENT;
  uint64_t cur = kFuseRootNodeId;
  size_t pos = 0;
  while (pos < abs_path.size()) {
    while (pos < abs_path.size() && abs_path[pos] == '/') ++pos;
    if (pos >= abs_path.size()) break;
    size_t next = abs_path.find('/', pos);
    std::string_view comp = (next == std::string_view::npos)
                                ? abs_path.substr(pos)
                                : abs_path.substr(pos, next - pos);
    if (comp != ".") {
      uint64_t child_img = 0;
      struct stat cst {};
      int rc = image_->lookup(to_img_ino(cur), comp, &child_img, &cst);
      if (rc != 0) return rc;
      cur = to_wire_ino(child_img);
    }
    if (next == std::string_view::npos) break;
    pos = next + 1;
  }
  if (nodeid_out) *nodeid_out = cur;
  if (st_out) return cached_getattr(to_img_ino(cur), st_out);
  return 0;
}

std::string OverlayBdFuseFs::inspect_summary_json() const {
  std::ostringstream os;
  os << "{\"fs_type\":\"" << fs_type_name() << "\""
     << ",\"block_size\":" << (image_ ? image_->block_size() : 0)
     << ",\"root_img_ino\":" << root_img_ino_
     << ",\"root_entries\":[";
  if (image_) {
    std::vector<ImageDirent> ents;
    if (cached_readdir(root_img_ino_, &ents) == 0) {
      bool first = true;
      for (const auto &e : ents) {
        if (e.name == "." || e.name == "..") continue;
        if (!first) os << ",";
        first = false;
        os << "{\"name\":\"" << e.name << "\",\"ino\":" << to_wire_ino(e.ino)
           << ",\"d_type\":" << static_cast<int>(e.d_type) << "}";
      }
    }
  }
  os << "]}";
  return os.str();
}

std::string OverlayBdFuseFs::format_overlayfs_mount_cmd(
    const std::string &lowerdir, const std::string &upperdir,
    const std::string &workdir, const std::string &merged) {
  return "mount -t overlay overlay -o lowerdir=" + lowerdir +
         ",upperdir=" + upperdir + ",workdir=" + workdir + " " + merged;
}

int OverlayBdFuseFs::lookup(uint64_t parent, std::string_view name,
                            uint64_t *nodeid, struct stat *stbuf) {
  if (!image_ || !nodeid || !stbuf) return -EINVAL;
  const uint64_t p_img = to_img_ino(parent);
  std::vector<ImageDirent> ents;
  int rc = cached_readdir(p_img, &ents);
  if (rc != 0) return rc;
  for (const auto &e : ents) {
    if (e.name == name) {
      int arc = cached_getattr(e.ino, stbuf);
      if (arc != 0) return arc;
      *nodeid = to_wire_ino(e.ino);
      return 0;
    }
  }
  return -ENOENT;
}

int OverlayBdFuseFs::forget(uint64_t /*nodeid*/, uint64_t /*nlookup*/) {
  return 0;
}

int OverlayBdFuseFs::getattr(uint64_t nodeid, struct stat *stbuf) {
  return cached_getattr(to_img_ino(nodeid), stbuf);
}

int OverlayBdFuseFs::setattr(uint64_t, struct stat *, int,
                             struct fuse_file_info *, uid_t, gid_t) {
  return -EROFS;
}

int OverlayBdFuseFs::statfs(struct statvfs *stbuf) {
  if (!image_ || !stbuf) return -EINVAL;
  return image_->statfs(stbuf);
}

int OverlayBdFuseFs::rename(uint64_t, std::string_view, uint64_t,
                            std::string_view, unsigned int) {
  return -EROFS;
}

int OverlayBdFuseFs::unlink(uint64_t, std::string_view, uid_t, gid_t) {
  return -EROFS;
}

int OverlayBdFuseFs::open(uint64_t nodeid, int flags, void **fh,
                          bool *keep_page_cache) {
  if (!image_ || !fh) return -EINVAL;
  const int acc = flags & O_ACCMODE;
  if (acc == O_WRONLY || acc == O_RDWR || (flags & (O_CREAT | O_TRUNC))) {
    return -EROFS;
  }
  struct stat st {};
  const uint64_t img_ino = to_img_ino(nodeid);
  int rc = cached_getattr(img_ino, &st);
  if (rc != 0) return rc;
  if (S_ISDIR(st.st_mode)) return -EISDIR;
  auto *h = new OpenFileHandle{img_ino};
  *fh = h;
  if (keep_page_cache) *keep_page_cache = true;
  return 0;
}

int OverlayBdFuseFs::creat(uint64_t, std::string_view, int, mode_t, uid_t,
                           gid_t, mode_t, uint64_t *, struct stat *, void **) {
  return -EROFS;
}

ssize_t OverlayBdFuseFs::read(
    uint64_t nodeid, void *fh, size_t size, off_t off,
    std::function<void(void *buf, size_t size)> read_cb) {
  if (!image_ || !read_cb || off < 0) return -EINVAL;
  const uint64_t img_ino =
      fh ? static_cast<OpenFileHandle *>(fh)->img_ino : to_img_ino(nodeid);
  std::string buf(size, '\0');
  ssize_t n =
      image_->read_file(img_ino, static_cast<uint64_t>(off), buf.data(), size);
  if (n < 0) return n;
  read_cb(buf.data(), static_cast<size_t>(n));
  return n;
}

ssize_t OverlayBdFuseFs::read_into(uint64_t nodeid, void *fh, char *dst_buf,
                                   size_t size, off_t off) {
  if (!image_ || !dst_buf || off < 0) return -EINVAL;
  const uint64_t img_ino =
      fh ? static_cast<OpenFileHandle *>(fh)->img_ino : to_img_ino(nodeid);
  return image_->read_file(img_ino, static_cast<uint64_t>(off), dst_buf, size);
}

ssize_t OverlayBdFuseFs::write(uint64_t, void *, const char *, size_t, off_t) {
  return -EROFS;
}

ssize_t OverlayBdFuseFs::write_buf(uint64_t, void *, struct fuse_bufvec *,
                                   off_t) {
  return -EROFS;
}

int OverlayBdFuseFs::fsync(uint64_t, void *, bool) { return 0; }
int OverlayBdFuseFs::flush(uint64_t, void *) { return 0; }

int OverlayBdFuseFs::release(uint64_t, void *fh) {
  delete static_cast<OpenFileHandle *>(fh);
  return 0;
}

int OverlayBdFuseFs::opendir(uint64_t nodeid, struct fuse_file_info *fi) {
  if (!image_ || !fi) return -EINVAL;
  const uint64_t img_ino = to_img_ino(nodeid);
  auto *dh = new OpenDirHandle();
  dh->img_ino = img_ino;
  int rc = cached_readdir(img_ino, &dh->entries);
  if (rc != 0) {
    delete dh;
    return rc;
  }
  fi->fh = reinterpret_cast<uint64_t>(dh);
  return 0;
}

int OverlayBdFuseFs::readdir(
    uint64_t nodeid, off_t off, void *dh_raw,
    int (*filler)(void *ctx, uint64_t nodeid, const char *name,
                  const struct stat *stbuf, off_t off),
    void *filler_ctx, int (*is_interrupted)(void *ctx), bool readdirplus,
    void *interrupted_ctx) {
  if (!image_ || !filler || off < 0) return -EINVAL;
  std::vector<ImageDirent> local_ents;
  const std::vector<ImageDirent> *ents = nullptr;
  if (dh_raw) {
    ents = &static_cast<OpenDirHandle *>(dh_raw)->entries;
  } else {
    int rc = cached_readdir(to_img_ino(nodeid), &local_ents);
    if (rc != 0) return rc;
    ents = &local_ents;
  }

  for (size_t i = static_cast<size_t>(off); i < ents->size(); ++i) {
    if (is_interrupted && is_interrupted(interrupted_ctx)) return -EINTR;
    const auto &e = (*ents)[i];
    struct stat st {};
    if (readdirplus) {
      if (cached_getattr(e.ino, &st) != 0) {
        st.st_ino = to_wire_ino(e.ino);
        st.st_mode = static_cast<mode_t>(e.d_type) << 12;
      }
    } else {
      st.st_ino = to_wire_ino(e.ino);
      st.st_mode = static_cast<mode_t>(e.d_type) << 12;
    }
    const off_t next_off = static_cast<off_t>(i + 1);
    if (filler(filler_ctx, to_wire_ino(e.ino), e.name.c_str(), &st, next_off) !=
        0) {
      break;
    }
  }
  return 0;
}

int OverlayBdFuseFs::releasedir(uint64_t, void *dh) {
  delete static_cast<OpenDirHandle *>(dh);
  return 0;
}

int OverlayBdFuseFs::mkdir(uint64_t, std::string_view, mode_t, uid_t, gid_t,
                           mode_t, uint64_t *, struct stat *) {
  return -EROFS;
}

int OverlayBdFuseFs::rmdir(uint64_t, std::string_view) { return -EROFS; }

int OverlayBdFuseFs::symlink(uint64_t, std::string_view, std::string_view,
                             uid_t, gid_t, uint64_t *, struct stat *) {
  return -EROFS;
}

ssize_t OverlayBdFuseFs::readlink(uint64_t nodeid, char *buf, size_t size) {
  if (!image_ || !buf) return -EINVAL;
  std::string target;
  int rc = image_->readlink(to_img_ino(nodeid), &target);
  if (rc != 0) return rc;
  const size_t n = std::min<size_t>(size, target.size());
  std::memcpy(buf, target.data(), n);
  return static_cast<ssize_t>(n);
}

int OverlayBdFuseFs::access(uint64_t nodeid, int mask, uid_t /*caller_uid*/,
                            gid_t /*caller_gid*/) {
  if (mask & W_OK) return -EROFS;
  struct stat st {};
  return cached_getattr(to_img_ino(nodeid), &st);
}

int OverlayBdFuseFs::getxattr(uint64_t nodeid, const char *name, char *value,
                              size_t size) {
  if (!image_ || !name) return -EINVAL;
  std::string val;
  int rc = image_->getxattr(to_img_ino(nodeid), name, &val);
  if (rc != 0) return rc;  // -ENODATA when absent (OverlayFS-safe)
  if (size == 0) return static_cast<int>(val.size());
  if (size < val.size()) return -ERANGE;
  if (!value) return -EINVAL;
  std::memcpy(value, val.data(), val.size());
  return static_cast<int>(val.size());
}

int OverlayBdFuseFs::listxattr(uint64_t nodeid, char *list, size_t size) {
  if (!image_) return -EINVAL;
  std::vector<std::string> names;
  int rc = image_->listxattr(to_img_ino(nodeid), &names);
  if (rc != 0) return rc;
  size_t total = 0;
  for (const auto &n : names) total += n.size() + 1;
  if (size == 0) return static_cast<int>(total);
  if (size < total) return -ERANGE;
  if (!list) return -EINVAL;
  size_t pos = 0;
  for (const auto &n : names) {
    std::memcpy(list + pos, n.data(), n.size());
    list[pos + n.size()] = '\0';
    pos += n.size() + 1;
  }
  return static_cast<int>(total);
}

int OverlayBdFuseFs::setxattr(uint64_t, const char *, const char *, size_t,
                              int) {
  return -EROFS;
}

int OverlayBdFuseFs::removexattr(uint64_t, const char *) { return -EROFS; }

}  // namespace overlaybd
}  // namespace OssFileSystem
