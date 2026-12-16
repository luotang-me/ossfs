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

#include "common/erofs_export.h"

#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>

namespace OssFileSystem {

namespace {

namespace fs = std::filesystem;

std::string json_escape_str(const std::string &in) {
  std::string out;
  out.reserve(in.size() + 8);
  for (unsigned char c : in) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

struct ExportEntry {
  std::string rel_path;
  std::string type;
  uint64_t size = 0;
  int64_t mtime = 0;
  uint32_t mode = 0;
};

int run_exec_no_shell(const std::vector<std::string> &argv) {
  if (argv.empty()) return -EINVAL;
  pid_t pid = ::fork();
  if (pid < 0) return -errno;
  if (pid == 0) {
    std::vector<char *> cargv;
    cargv.reserve(argv.size() + 1);
    for (const auto &a : argv) {
      cargv.push_back(const_cast<char *>(a.c_str()));
    }
    cargv.push_back(nullptr);
    ::execvp(cargv[0], cargv.data());
    _exit(127);
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno == EINTR) continue;
    return -errno;
  }
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status) == 0 ? 0 : -EIO;
  }
  return -EIO;
}

}  // namespace

std::string find_mkfs_erofs_binary() {
  const char *path_env = std::getenv("PATH");
  if (!path_env) path_env = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  std::stringstream ss(path_env);
  std::string dir;
  while (std::getline(ss, dir, ':')) {
    if (dir.empty()) continue;
    std::string candidate = dir + "/mkfs.erofs";
    if (::access(candidate.c_str(), X_OK) == 0) {
      return candidate;
    }
  }
  return {};
}

ErofsExportResult export_erofs_dataset(const ErofsExportOptions &opts) {
  ErofsExportResult res;
  if (opts.source_dir.empty()) {
    res.error = "source_dir is required";
    return res;
  }

  std::error_code ec;
  if (!fs::is_directory(opts.source_dir, ec)) {
    res.error = "source_dir is not a readable directory: " + opts.source_dir;
    return res;
  }

  res.output_image = opts.output_image;
  res.manifest_path = opts.manifest_path;
  if (res.manifest_path.empty()) {
    if (!opts.output_image.empty()) {
      res.manifest_path = opts.output_image + ".manifest.json";
    } else {
      res.manifest_path = opts.source_dir + "/erofs_manifest.json";
    }
  }

  std::vector<ExportEntry> entries;
  fs::path root(opts.source_dir);
  for (auto it = fs::recursive_directory_iterator(
           root, fs::directory_options::skip_permission_denied, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    const fs::path &p = it->path();
    fs::path rel = fs::relative(p, root, ec);
    if (ec) continue;

    struct stat st {};
    if (::lstat(p.c_str(), &st) != 0) continue;

    ExportEntry e;
    e.rel_path = "/" + rel.generic_string();
    e.mtime = static_cast<int64_t>(st.st_mtim.tv_sec);
    e.mode = static_cast<uint32_t>(st.st_mode & 07777);
    if (S_ISDIR(st.st_mode)) {
      e.type = "dir";
      res.dir_count++;
    } else if (S_ISLNK(st.st_mode)) {
      e.type = "symlink";
      e.size = static_cast<uint64_t>(st.st_size);
      res.symlink_count++;
    } else if (S_ISREG(st.st_mode)) {
      e.type = "file";
      e.size = static_cast<uint64_t>(st.st_size);
      res.file_count++;
      res.total_bytes += e.size;
    } else {
      continue;
    }
    entries.push_back(std::move(e));
  }

  std::sort(entries.begin(), entries.end(),
            [](const ExportEntry &a, const ExportEntry &b) {
              return a.rel_path < b.rel_path;
            });

  const std::string mkfs_bin = find_mkfs_erofs_binary();
  res.mkfs_erofs_available = !mkfs_bin.empty();

  if (opts.fscache_mode) {
    res.mount_command = "mount -t erofs -o fsid=" + opts.fsid +
                        ",domain_id=ossfs2 none /mnt/erofs-dataset";
  } else if (!opts.output_image.empty()) {
    res.mount_command = "mount -t erofs -o loop,ro " + opts.output_image +
                        " /mnt/erofs-dataset";
  }

  // Write deterministic JSON manifest.
  {
    fs::path mp(res.manifest_path);
    if (mp.has_parent_path()) {
      fs::create_directories(mp.parent_path(), ec);
    }
    std::ofstream ofs(res.manifest_path, std::ios::trunc);
    if (!ofs.is_open()) {
      res.error = "failed to write manifest: " + res.manifest_path;
      return res;
    }
    ofs << "{\n";
    ofs << "  \"format\": \"ossfs2-erofs-manifest-v1\",\n";
    ofs << "  \"source_dir\": \"" << json_escape_str(opts.source_dir)
        << "\",\n";
    ofs << "  \"output_image\": \"" << json_escape_str(opts.output_image)
        << "\",\n";
    ofs << "  \"compression\": \"" << json_escape_str(opts.compression)
        << "\",\n";
    ofs << "  \"fscache_mode\": " << (opts.fscache_mode ? "true" : "false")
        << ",\n";
    ofs << "  \"fsid\": \"" << json_escape_str(opts.fsid) << "\",\n";
    ofs << "  \"dir_count\": " << res.dir_count << ",\n";
    ofs << "  \"file_count\": " << res.file_count << ",\n";
    ofs << "  \"symlink_count\": " << res.symlink_count << ",\n";
    ofs << "  \"total_bytes\": " << res.total_bytes << ",\n";
    ofs << "  \"recommended_mount\": \"" << json_escape_str(res.mount_command)
        << "\",\n";
    ofs << "  \"entries\": [\n";
    for (size_t i = 0; i < entries.size(); ++i) {
      const auto &e = entries[i];
      ofs << "    {\"path\": \"" << json_escape_str(e.rel_path)
          << "\", \"type\": \"" << e.type << "\", \"size\": " << e.size
          << ", \"mtime\": " << e.mtime << ", \"mode\": " << e.mode << "}";
      if (i + 1 < entries.size()) ofs << ",";
      ofs << "\n";
    }
    ofs << "  ]\n";
    ofs << "}\n";
    if (!ofs.good()) {
      res.error = "I/O error writing manifest: " + res.manifest_path;
      return res;
    }
  }

  if (opts.build_image && !opts.output_image.empty()) {
    if (!res.mkfs_erofs_available) {
      res.ok = true;
      res.image_built = false;
      res.error =
          "mkfs.erofs not found in PATH (manifest written; install erofs-utils "
          "to build .erofs image)";
      return res;
    }
    std::vector<std::string> argv;
    argv.push_back(mkfs_bin);
    if (opts.compression == "lz4hc" || opts.compression == "lz4" ||
        opts.compression == "zstd" || opts.compression == "deflate") {
      argv.push_back("-z" + opts.compression);
    }
    argv.push_back(opts.output_image);
    argv.push_back(opts.source_dir);
    int rc = run_exec_no_shell(argv);
    if (rc != 0) {
      res.error = "mkfs.erofs failed for " + opts.output_image;
      return res;
    }
    res.image_built = true;
  }

  res.ok = true;
  return res;
}

}  // namespace OssFileSystem
