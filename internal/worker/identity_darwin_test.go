//go:build darwin

package worker

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestKinfoSampleReportsAnExitingProcess(t *testing.T) {
	var k unix.KinfoProc
	k.Proc.P_flag = 0x4 // P_LP64
	if kinfoSample(&k).exiting {
		t.Fatal("a running process is reported as exiting")
	}
	k.Proc.P_flag |= 0x2000 // P_WEXIT
	if s := kinfoSample(&k); !s.exiting || s.zombie {
		t.Fatalf("%+v", s)
	}
}
