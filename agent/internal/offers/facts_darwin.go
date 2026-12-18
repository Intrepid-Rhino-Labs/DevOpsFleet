package offers

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <IOKit/IOKitLib.h>
#include <IOKit/ps/IOPowerSources.h>
#include <IOKit/ps/IOPSKeys.h>

// 1 on AC power, 0 on battery or UPS, -1 when it can't be read.
static int fleet_on_ac(void) {
	CFTypeRef info = IOPSCopyPowerSourcesInfo();
	if (info == NULL) return -1;
	CFStringRef type = IOPSGetProvidingPowerSourceType(info);
	int rc = type == NULL ? -1 : CFStringCompare(type, CFSTR(kIOPMACPowerKey), 0) == kCFCompareEqualTo;
	CFRelease(info);
	return rc;
}

// Nanoseconds since the last keyboard or mouse event, or -1 when it can't be read.
static long long fleet_idle_ns(void) {
	io_service_t hid = IOServiceGetMatchingService(0, IOServiceMatching("IOHIDSystem"));
	if (hid == 0) return -1;
	CFTypeRef v = IORegistryEntryCreateCFProperty(hid, CFSTR("HIDIdleTime"), kCFAllocatorDefault, 0);
	IOObjectRelease(hid);
	if (v == NULL) return -1;
	long long ns = -1;
	if (CFGetTypeID(v) == CFNumberGetTypeID()) {
		CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, &ns);
	}
	CFRelease(v);
	return ns;
}
*/
import "C"

import (
	"errors"
	"time"
)

// ReadPower reads the Mac's power source from IOKit.
func ReadPower() Power {
	switch C.fleet_on_ac() {
	case 1:
		return PowerAC
	case 0:
		return PowerBattery
	}
	return PowerUnknown
}

// ReadIdle reads how long since the keyboard or mouse was last used, from IOKit's HID system.
func ReadIdle() (time.Duration, error) {
	ns := int64(C.fleet_idle_ns())
	if ns < 0 {
		return 0, errors.New("HIDIdleTime unreadable")
	}
	return time.Duration(ns), nil
}

// Read is the facts as this Mac has them now. An idle time that can't be read counts as in use.
func Read() Facts {
	idle, _ := ReadIdle()
	return Facts{Now: time.Now(), Power: ReadPower(), Idle: idle}
}
