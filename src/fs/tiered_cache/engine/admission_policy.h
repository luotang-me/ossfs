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

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include "cache_engine.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace engine {

// Cache admission filter deciding whether an incoming cold block should be
// persisted to SSD/NVMe (prevents one-hit sequential scans from polluting hot
// working sets and reduces NVMe write amplification).
class ICacheAdmissionPolicy {
 public:
  virtual ~ICacheAdmissionPolicy() = default;
  virtual AdmissionPolicyKind kind() const = 0;
  // Records an access for `key_hash` and returns true if the block should be
  // admitted into the cache given `current_fill_ratio` in [0.0, 1.0].
  virtual bool should_admit(uint64_t key_hash, double current_fill_ratio) = 0;
  virtual void record_access(uint64_t key_hash) = 0;
  virtual void reset() = 0;
  virtual uint64_t accepted() const = 0;
  virtual uint64_t rejected() const = 0;
};

class AlwaysAdmitPolicy : public ICacheAdmissionPolicy {
 public:
  AdmissionPolicyKind kind() const override {
    return AdmissionPolicyKind::kAlways;
  }
  bool should_admit(uint64_t /*key_hash*/,
                    double /*current_fill_ratio*/) override {
    accepted_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  void record_access(uint64_t /*key_hash*/) override {}
  void reset() override {}
  uint64_t accepted() const override {
    return accepted_.load(std::memory_order_relaxed);
  }
  uint64_t rejected() const override { return 0; }

 private:
  std::atomic<uint64_t> accepted_{0};
};

// Windowed 4-bit 4-row Count-Min Sketch (TinyLFU-style) admission filter.
// Features:
//   - Compact fixed memory (~32 KiB for 16,384 counters × 4 rows).
//   - Periodic aging (halving all 4-bit counters when sample_count reaches
//     reset_window) so stale historical hits fade smoothly.
//   - Automatic warmup bypass when cache fill ratio < warmup_bypass_ratio
//     (still trains the sketch while avoiding empty-cache misses).
class WindowedTinyLfuPolicy : public ICacheAdmissionPolicy {
 public:
  struct Options {
    size_t width = 16384;          // Power-of-2 counters per row (4 rows)
    uint32_t min_frequency = 2;    // Minimum estimated frequency to admit
    uint64_t reset_window = 65536; // Samples between halving decay
    double warmup_bypass_ratio = 0.50;
  };

  explicit WindowedTinyLfuPolicy(Options opts);
  WindowedTinyLfuPolicy() : WindowedTinyLfuPolicy(Options{}) {}

  AdmissionPolicyKind kind() const override {
    return AdmissionPolicyKind::kTinyLfu;
  }
  bool should_admit(uint64_t key_hash, double current_fill_ratio) override;
  void record_access(uint64_t key_hash) override;
  uint32_t estimate_frequency(uint64_t key_hash) const;
  void reset() override;
  uint64_t accepted() const override {
    return accepted_.load(std::memory_order_relaxed);
  }
  uint64_t rejected() const override {
    return rejected_.load(std::memory_order_relaxed);
  }
  uint64_t decays() const { return decays_.load(std::memory_order_relaxed); }

 private:
  uint32_t increment_and_estimate_locked(uint64_t key_hash);
  uint32_t estimate_locked(uint64_t key_hash) const;
  void decay_locked();
  uint8_t get_nibble_locked(size_t row, size_t col) const;
  void set_nibble_locked(size_t row, size_t col, uint8_t val);

  Options opts_;
  size_t width_mask_ = 0;
  mutable std::mutex mu_;
  // 4 rows × (width / 2) bytes (two 4-bit counters per byte).
  std::vector<uint8_t> table_;
  uint64_t samples_ = 0;

  std::atomic<uint64_t> accepted_{0};
  std::atomic<uint64_t> rejected_{0};
  std::atomic<uint64_t> decays_{0};
};

std::unique_ptr<ICacheAdmissionPolicy> create_admission_policy(
    AdmissionPolicyKind kind, double warmup_bypass_ratio = 0.50);

}  // namespace engine
}  // namespace tiered_cache
}  // namespace OssFileSystem
