package display

/*
#cgo LDFLAGS: -framework CoreGraphics -framework CoreFoundation
#include <CoreGraphics/CoreGraphics.h>

// All modes, including the 1x ("low resolution") ones, which are what cut the pixel count.
static CFArrayRef fleet_copy_modes(CGDirectDisplayID d) {
	const void *keys[] = { kCGDisplayShowDuplicateLowResolutionModes };
	const void *vals[] = { kCFBooleanTrue };
	CFDictionaryRef opts = CFDictionaryCreate(NULL, keys, vals, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFArrayRef modes = CGDisplayCopyAllDisplayModes(d, opts);
	CFRelease(opts);
	return modes;
}

static long fleet_count(CFArrayRef a) { return a ? CFArrayGetCount(a) : 0; }
static CGDisplayModeRef fleet_at(CFArrayRef a, long i) { return (CGDisplayModeRef)CFArrayGetValueAtIndex(a, i); }

// For this process only: macOS restores the previous mode when the agent exits.
static int fleet_apply(CGDirectDisplayID d, CGDisplayModeRef m) {
	CGDisplayConfigRef cfg;
	if (CGBeginDisplayConfiguration(&cfg) != kCGErrorSuccess) return -1;
	if (CGConfigureDisplayWithDisplayMode(cfg, d, m, NULL) != kCGErrorSuccess) { CGCancelDisplayConfiguration(cfg); return -2; }
	return CGCompleteDisplayConfiguration(cfg, kCGConfigureForAppOnly) == kCGErrorSuccess ? 0 : -3;
}
*/
import "C"

import (
	"errors"
	"sync"
)

type coreGraphics struct {
	mu     sync.Mutex
	arrays []C.CFArrayRef // kept: mode handles are valid while their array lives
}

func CoreGraphics() (Backend, error) { return &coreGraphics{}, nil }

func desc(m C.CGDisplayModeRef) Desc {
	return Desc{W: int(C.CGDisplayModeGetWidth(m)), H: int(C.CGDisplayModeGetHeight(m)),
		PW: int(C.CGDisplayModeGetPixelWidth(m)), PH: int(C.CGDisplayModeGetPixelHeight(m))}
}

func (g *coreGraphics) Modes() ([]Mode, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	arr := C.fleet_copy_modes(C.CGMainDisplayID())
	if arr == 0 {
		return nil, errors.New("no display modes")
	}
	g.arrays = append(g.arrays, arr)
	var out []Mode
	for i := C.long(0); i < C.fleet_count(arr); i++ {
		m := C.fleet_at(arr, i)
		if C.CGDisplayModeIsUsableForDesktopGUI(m) {
			out = append(out, Mode{Handle: m, Desc: desc(m)})
		}
	}
	return out, nil
}

func (g *coreGraphics) Current() (Desc, error) {
	m := C.CGDisplayCopyDisplayMode(C.CGMainDisplayID())
	if m == 0 {
		return Desc{}, errors.New("no current mode")
	}
	defer C.CGDisplayModeRelease(m)
	return desc(m), nil
}

func (g *coreGraphics) Apply(m Mode) error {
	h, ok := m.Handle.(C.CGDisplayModeRef)
	if !ok {
		return errors.New("bad mode handle")
	}
	if rc := C.fleet_apply(C.CGMainDisplayID(), h); rc != 0 {
		return errors.New("display configuration failed")
	}
	return nil
}
