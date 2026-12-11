package app

/*
#cgo LDFLAGS: -framework CoreGraphics
#include <CoreGraphics/CoreGraphics.h>

static double secondsSinceInput(void) {
	return CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateHIDSystemState, kCGAnyInputEventType);
}
*/
import "C"

import "time"

// systemIdleTime returns how long ago the last keyboard or mouse input was.
func systemIdleTime() time.Duration {
	return time.Duration(float64(C.secondsSinceInput()) * float64(time.Second))
}
