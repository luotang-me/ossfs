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

#pragma once

#include <photon/common/estring.h>

#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

// P49 (P0-A23, ByteFuse mount_options.h): Escape-aware CSV mount option
// splitter (tracks backslash parity, splits only on unescaped `,`) and octal /
// backslash escape decoder (e.g. `\040`, `\054`, `\075`, `\,`, `\\`).
inline bool decode_mount_option(std::string_view raw, std::string *out) {
  if (!out) return false;
  out->clear();
  out->reserve(raw.size());
  for (size_t i = 0; i < raw.size(); ++i) {
    if (raw[i] == '\\' && i + 1 < raw.size()) {
      if (i + 3 < raw.size() && raw[i + 1] >= '0' && raw[i + 1] <= '3' &&
          raw[i + 2] >= '0' && raw[i + 2] <= '7' && raw[i + 3] >= '0' &&
          raw[i + 3] <= '7') {
        unsigned val = static_cast<unsigned>(raw[i + 1] - '0') * 64U +
                       static_cast<unsigned>(raw[i + 2] - '0') * 8U +
                       static_cast<unsigned>(raw[i + 3] - '0');
        if (val == 0) {
          // Reject embedded NUL (`\000`) to prevent string truncation injection.
          return false;
        }
        out->push_back(static_cast<char>(val));
        i += 3;
        continue;
      }
      out->push_back(raw[i + 1]);
      ++i;
      continue;
    }
    out->push_back(raw[i]);
  }
  return true;
}

// P74 (G71-P0-33): Checked option splitter distinguishing parse failure
// (std::nullopt on invalid `\000` NUL escape) from a legitimately empty option
// string, so callers fail CLOSED instead of silently stripping `ro` / options!
inline std::optional<std::vector<std::string>> split_mount_options_checked(
    std::string_view opts_csv, bool decode = true) {
  std::vector<std::string> tokens;
  size_t start = 0;
  size_t backslashes = 0;
  for (size_t i = 0; i <= opts_csv.size(); ++i) {
    bool at_end = (i == opts_csv.size());
    bool is_unescaped_comma =
        (!at_end && opts_csv[i] == ',' && (backslashes % 2 == 0));
    if (at_end || is_unescaped_comma) {
      std::string_view raw_tok = opts_csv.substr(start, i - start);
      if (!raw_tok.empty()) {
        if (decode) {
          std::string dec;
          if (!decode_mount_option(raw_tok, &dec)) {
            return std::nullopt;
          }
          tokens.push_back(std::move(dec));
        } else {
          tokens.emplace_back(raw_tok);
        }
      }
      start = i + 1;
      backslashes = 0;
    } else if (opts_csv[i] == '\\') {
      ++backslashes;
    } else {
      backslashes = 0;
    }
  }
  return tokens;
}

inline std::vector<std::string> split_mount_options(std::string_view opts_csv,
                                                    bool decode = true) {
  auto checked = split_mount_options_checked(opts_csv, decode);
  return checked.has_value() ? std::move(*checked) : std::vector<std::string>{};
}

// Safely appends `,opt` to a CSV mount-option string, guarding against a lone
// trailing backslash which would otherwise escape the separator comma.
inline void append_mount_option_safe(std::string *opts, std::string_view opt) {
  if (!opts || opt.empty()) return;
  if (!opts->empty()) {
    size_t bs = 0;
    for (size_t i = opts->size(); i > 0 && (*opts)[i - 1] == '\\'; --i) {
      ++bs;
    }
    if ((bs % 2) == 1) {
      opts->push_back('\\');
    }
    opts->push_back(',');
  }
  opts->append(opt.data(), opt.size());
}

// P39-5 + P49 (P0-A23) + P74 (G71-P0-33): Detect contradictory read-only +
// read-write mount options (e.g. `-o ro,rw` or escaped `-o ro\075true,rw`),
// failing CLOSED (returning true) when option decoding rejects `\000`.
inline bool has_contradictory_ro_rw_options(std::string_view opts_csv) {
  auto toks = split_mount_options_checked(opts_csv, /*decode=*/true);
  if (!toks.has_value()) {
    return true;
  }
  bool saw_ro = false;
  bool saw_rw = false;
  for (const auto &tok : *toks) {
    if (tok == "ro" || tok == "ro=true" || tok == "ro=1") {
      saw_ro = true;
    } else if (tok == "rw" || tok == "rw=true" || tok == "rw=1") {
      saw_rw = true;
    }
  }
  return saw_ro && saw_rw;
}

namespace fstab_detail {

inline bool is_known_cli_subcommand(std::string_view tok) {
  static const std::unordered_set<std::string_view> kSubcommands = {
      "mount",      "stats",      "run_task",      "authorize",
      "link",       "admin",      "versions",      "trash",
      "upgrade",    "sys-probe",  "erofs-export",  "rdma-peer",
      "rdma-s3-gateway", "ebpf-trace", "cache-check", "kctl",
      "monitor",    "controller", "control-worker", "version",
      "help",
  };
  return kSubcommands.count(tok) > 0;
}

struct ParsedFstabInvocation {
  std::string source;
  std::string mountpoint;
  std::vector<std::string> opt_chunks;
  bool saw_r = false;
  bool saw_w = false;
};

inline bool parse_fstab_invocation(int argc, char *argv[],
                                   ParsedFstabInvocation *out) {
  if (argc < 3 || !argv || !argv[0]) return false;
  std::string_view argv0(argv[0]);
  size_t slash = argv0.rfind('/');
  std::string_view base =
      (slash == std::string_view::npos) ? argv0 : argv0.substr(slash + 1);
  const bool is_mount_helper = (base.rfind("mount.", 0) == 0);

  if (!is_mount_helper && argv[1] != nullptr) {
    std::string_view a1(argv[1]);
    if (a1.empty() || is_known_cli_subcommand(a1) ||
        a1.rfind("--", 0) == 0 || a1 == "-h" || a1 == "-V" || a1 == "-c") {
      return false;
    }
  }

  ParsedFstabInvocation parsed;
  std::vector<std::string> positionals;
  bool saw_mount_flag = false;
  for (int i = 1; i < argc; ++i) {
    if (!argv[i]) return false;
    std::string_view a(argv[i]);
    if (a == "-o") {
      if (i + 1 >= argc || !argv[i + 1]) return false;
      parsed.opt_chunks.emplace_back(argv[++i]);
      saw_mount_flag = true;
    } else if (a.size() > 2 && a.rfind("-o", 0) == 0) {
      parsed.opt_chunks.emplace_back(a.substr(2));
      saw_mount_flag = true;
    } else if (a == "-n" || a == "-v" || a == "-s" || a == "-f") {
      saw_mount_flag = true;
    } else if (a == "-r") {
      parsed.saw_r = true;
      saw_mount_flag = true;
    } else if (a == "-w") {
      parsed.saw_w = true;
      saw_mount_flag = true;
    } else if (a == "-t" && is_mount_helper) {
      if (i + 1 >= argc || !argv[i + 1]) return false;
      ++i;  // skip fstype passed to mount helper
      saw_mount_flag = true;
    } else if (!a.empty() && a.front() == '-') {
      return false;
    } else {
      positionals.emplace_back(a);
    }
  }
  if (positionals.size() != 2 || positionals[0].empty() ||
      positionals[1].empty()) {
    return false;
  }
  if (!is_mount_helper && !saw_mount_flag && argc != 3) {
    return false;
  }
  parsed.source = std::move(positionals[0]);
  parsed.mountpoint = std::move(positionals[1]);
  if (out) *out = std::move(parsed);
  return true;
}

}  // namespace fstab_detail

// fstab / mount(8) invocation detector:
// Supports `ossfs2 <src> <dir> -o <opts>`, `mount -t ossfs2 <src> <dir>`
// (without `-o`, `argc == 3`), and standard `mount(8)` flags (`-n`, `-v`,
// `-r`, `-w`, `-s`, `-f`).
inline bool is_fstab_mount_invocation(int argc, char *argv[]) {
  return fstab_detail::parse_fstab_invocation(argc, argv, nullptr);
}

inline bool is_fstab_args(int argc, char *argv[]) {
  return is_fstab_mount_invocation(argc, argv);
}

inline std::vector<std::string> parse_fstab(int argc, char *argv[]) {
  fstab_detail::ParsedFstabInvocation inv;
  if (!fstab_detail::parse_fstab_invocation(argc, argv, &inv)) {
    return {};
  }

  std::vector<std::string> all_tokens;
  for (const auto &chunk : inv.opt_chunks) {
    auto checked = split_mount_options_checked(chunk, /*decode=*/true);
    if (!checked.has_value()) {
      // P74 (G71-P0-33): Fail CLOSED on invalid `\000` escape (NEVER strip ro).
      return {};
    }
    for (auto &tok : *checked) {
      all_tokens.push_back(std::move(tok));
    }
  }
  if (inv.saw_r) all_tokens.emplace_back("ro");
  if (inv.saw_w) all_tokens.emplace_back("rw");

  // Reject contradictory `ro` + `rw` options across all `-o` chunks and `-r`/`-w`.
  bool saw_ro = false;
  bool saw_rw = false;
  for (const auto &tok : all_tokens) {
    if (tok == "ro" || tok == "ro=true" || tok == "ro=1") {
      saw_ro = true;
    } else if (tok == "rw" || tok == "rw=true" || tok == "rw=1") {
      saw_rw = true;
    }
  }
  if (saw_ro && saw_rw) {
    return {};
  }

  auto is_ignored = [](estring_view key) {
    // These hard-coded options listed aren't relevant to Ossfs.
    // "auto" - "nosuid" may come in from fstab, but we can't handle them.
    // "rw" is our default behavior, so we ignore it.
    static const std::unordered_set<estring> kIgnoredOptions = {
        "auto",   "noauto", "user",  "nouser", "users",  "_netdev",
        "nofail", "dev",    "nodev", "suid",   "nosuid", "rw",
    };
    if (kIgnoredOptions.count(key)) return true;
    // Options prefixed with `x-` are 'comments' in fstab, and we ignore them.
    return key.starts_with("x-");
  };

  // The first argument (program name) can be omitted.
  std::vector<std::string> args = {"mount", inv.mountpoint, "--oss_bucket",
                                   inv.source};

  for (const auto &token : all_tokens) {
    if (token.empty()) continue;

    auto eq_pos = token.find('=');
    if (eq_pos != std::string::npos) {
      auto key = estring_view(token.data(), eq_pos);
      if (!key.empty() && !is_ignored(key)) {
        args.emplace_back("--" + token);
      }
    } else if (!is_ignored(estring_view(token))) {
      args.emplace_back("--" + token);
    }
  }
  return args;
}