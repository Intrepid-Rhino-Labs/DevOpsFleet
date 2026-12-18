package status

/*
#include <mach/mach.h>
#include <mach/processor_info.h>
#include <stdlib.h>

// Each core's (user, system, idle, nice) ticks, from host_processor_info. host_statistics isn't used for
// these: macOS rate-limits it for programs that aren't Apple's, and then hands back its last numbers, so two
// readings less than a second apart can be identical. Returns the number of cores, or -1.
static int fleet_cpu_ticks(unsigned int *t, int max) {
	natural_t n;
	processor_info_array_t info;
	mach_msg_type_number_t count;
	if (host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &n, &info, &count) != KERN_SUCCESS) return -1;
	int ok = (int)n <= max && count >= n * CPU_STATE_MAX;
	for (natural_t i = 0; ok && i < n; i++)
		for (int j = 0; j < CPU_STATE_MAX; j++) t[i * CPU_STATE_MAX + j] = (unsigned int)info[i * CPU_STATE_MAX + j];
	vm_deallocate(mach_task_self(), (vm_address_t)info, count * sizeof(integer_t));
	return ok ? (int)n : -1;
}

// Memory in use the way Activity Monitor roughly counts it: active + wired + compressed.
static int fleet_mem_used(unsigned long long *used) {
	vm_statistics64_data_t v;
	mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
	if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&v, &count) != KERN_SUCCESS) return -1;
	vm_size_t page;
	if (host_page_size(mach_host_self(), &page) != KERN_SUCCESS) return -1;
	*used = ((unsigned long long)v.active_count + v.wire_count + v.compressor_page_count) * page;
	return 0;
}
*/
import "C"

// cpuTicks is each core's (user, system, idle, nice) ticks, one core after another.
func cpuTicks() []uint64 {
	const maxCores = 1024
	t := make([]C.uint, maxCores*4)
	n := int(C.fleet_cpu_ticks(&t[0], maxCores))
	if n <= 0 {
		return nil
	}
	out := make([]uint64, n*4)
	for i := range out {
		out[i] = uint64(t[i])
	}
	return out
}

func memUsed() *uint64 {
	var u C.ulonglong
	if C.fleet_mem_used(&u) != 0 {
		return nil
	}
	v := uint64(u)
	return &v
}

func loadAvg() []float64 {
	var l [3]C.double
	if C.getloadavg(&l[0], 3) != 3 {
		return nil
	}
	return []float64{round2(float64(l[0])), round2(float64(l[1])), round2(float64(l[2]))}
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }
