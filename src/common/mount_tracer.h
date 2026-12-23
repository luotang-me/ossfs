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

#include <chrono>
#include <cstdint>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace OssFileSystem {

// P22 (P2-2, ByteFuse MountTracer):
// Records ordered mount-lifecycle phase transitions (startup, probe, backend
// init, recovery, transport bind, ready, unmount drain) with microsecond
// durations and error codes for UDS admin `debug-bundle` and crash triage.
enum class MountPhase : uint8_t {
  kParseOptions = 0,
  kProbeCpu,
  kValidateStaging,
  kInitCredentials,
  kInitBackend,
  kRecoverState,
  kStartTransport,
  kReady,
  kUnmountDrain,
  kStopped,
};

inline const char *mount_phase_name(MountPhase p) {
  switch (p) {
    case MountPhase::kParseOptions:
      return "parse_options";
    case MountPhase::kProbeCpu:
      return "probe_cpu";
    case MountPhase::kValidateStaging:
      return "validate_staging";
    case MountPhase::kInitCredentials:
      return "init_credentials";
    case MountPhase::kInitBackend:
      return "init_backend";
    case MountPhase::kRecoverState:
      return "recover_state";
    case MountPhase::kStartTransport:
      return "start_transport";
    case MountPhase::kReady:
      return "ready";
    case MountPhase::kUnmountDrain:
      return "unmount_drain";
    case MountPhase::kStopped:
      return "stopped";
  }
  return "unknown";
}

class MountTracer {
 public:
  struct Span {
    MountPhase phase = MountPhase::kParseOptions;
    uint64_t start_us = 0;
    uint64_t duration_us = 0;
    int status = 0;
    std::string detail;
  };

  static MountTracer &global() {
    static MountTracer inst;
    return inst;
  }

  class PhaseGuard {
   public:
    PhaseGuard(MountTracer *tracer, MountPhase phase, std::string detail = {})
        : tracer_(tracer ? tracer : &MountTracer::global()),
          phase_(phase),
          start_us_(now_us()),
          detail_(std::move(detail)) {}

    ~PhaseGuard() { finish(status_); }

    void set_status(int st, std::string detail = {}) {
      status_ = st;
      if (!detail.empty()) detail_ = std::move(detail);
    }

    void finish(int st) {
      if (finished_) return;
      finished_ = true;
      uint64_t end_us = now_us();
      uint64_t dur = (end_us >= start_us_) ? (end_us - start_us_) : 0;
      tracer_->record_span(Span{phase_, start_us_, dur, st, detail_});
    }

    PhaseGuard(const PhaseGuard &) = delete;
    PhaseGuard &operator=(const PhaseGuard &) = delete;

   private:
    MountTracer *tracer_;
    MountPhase phase_;
    uint64_t start_us_ = 0;
    int status_ = 0;
    bool finished_ = false;
    std::string detail_;
  };

  void record_span(Span s) {
    std::lock_guard<std::mutex> lk(mu_);
    if (spans_.size() >= 256) spans_.erase(spans_.begin());
    current_phase_ = s.phase;
    spans_.push_back(std::move(s));
  }

  void mark_phase(MountPhase phase, int status = 0, std::string detail = {}) {
    record_span(Span{phase, now_us(), 0, status, std::move(detail)});
  }

  MountPhase current_phase() const {
    std::lock_guard<std::mutex> lk(mu_);
    return current_phase_;
  }

  std::vector<Span> snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return spans_;
  }

  void reset() {
    std::lock_guard<std::mutex> lk(mu_);
    spans_.clear();
    current_phase_ = MountPhase::kParseOptions;
  }

  std::string format_json() const {
    auto list = snapshot();
    auto esc = [](std::string_view s) {
      std::string out;
      for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
      }
      return out;
    };
    std::ostringstream oss;
    oss << "{\"current_phase\":\"" << mount_phase_name(current_phase())
        << "\",\"spans\":[";
    for (size_t i = 0; i < list.size(); ++i) {
      if (i > 0) oss << ',';
      oss << "{\"phase\":\"" << mount_phase_name(list[i].phase)
          << "\",\"duration_us\":" << list[i].duration_us
          << ",\"status\":" << list[i].status
          << ",\"detail\":\"" << esc(list[i].detail) << "\"}";
    }
    oss << "]}";
    return oss.str();
  }

 private:
  static uint64_t now_us() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  mutable std::mutex mu_;
  MountPhase current_phase_ = MountPhase::kParseOptions;
  std::vector<Span> spans_;
};

}  // namespace OssFileSystem
