// Package awake keeps the Mac from sleeping while the agent runs (what `caffeinate -ims` did).
package awake

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <stdlib.h>

static int fleet_hold(const char *kind, IOPMAssertionID *id) {
	CFStringRef type = CFStringCreateWithCString(NULL, kind, kCFStringEncodingUTF8);
	CFStringRef why = CFSTR("Fleet: keeping this Mac reachable");
	IOReturn rc = IOPMAssertionCreateWithName(type, kIOPMAssertionLevelOn, why, id);
	CFRelease(type);
	return rc == kIOReturnSuccess ? 0 : -1;
}
*/
import "C"

import "unsafe"

// Hold prevents idle sleep (and system sleep while on power). Assertions end with the process.
func Hold() error {
	for _, kind := range []string{"PreventUserIdleSystemSleep", "PreventSystemSleep"} {
		ck := C.CString(kind)
		var id C.IOPMAssertionID
		rc := C.fleet_hold(ck, &id)
		C.free(unsafe.Pointer(ck))
		if rc != 0 {
			return errAssert(kind)
		}
	}
	return nil
}

type errAssert string

func (e errAssert) Error() string { return "power assertion failed: " + string(e) }
