#pragma once

#include <windows.h>
#include <intrin.h>
#include <emmintrin.h>

namespace CpuTiming {
	// Long intervals can include scheduling delays. Zero represents unavailable data.
	inline constexpr unsigned long long MaxSampleCycles = 1'000'000;

	inline bool IsUsable(unsigned long long cycles) {
		return cycles > 0 && cycles <= MaxSampleCycles;
	}

	template<typename Work>
	unsigned long long MeasureAverage(int iterations, Work work) {
		unsigned long long total = 0;
		int valid = 0;
		for (int i = 0; i < iterations; ++i) {
			PROCESSOR_NUMBER before{}, after{};
			::GetCurrentProcessorNumberEx(&before);
			_mm_lfence();
			const auto start = __rdtsc();
			_mm_lfence();
			work();
			_mm_lfence();
			const auto end = __rdtsc();
			_mm_lfence();
			::GetCurrentProcessorNumberEx(&after);
			if (before.Group != after.Group || before.Number != after.Number ||
				end <= start || !IsUsable(end - start))
				continue;
			total += end - start;
			++valid;
		}
		return valid > iterations / 2 ? total / valid : 0;
	}
}
