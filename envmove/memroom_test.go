package main

import "testing"

func TestImageShortfall(t *testing.T) {
	const mib = 1024
	// a 2 GiB guest using 600 MiB, kernel reserves 300 MiB: fits
	if s := imageShortfall(2048*mib, 1148*mib, 900*mib); s != 0 {
		t.Errorf("fits, got a shortfall of %d KiB", s)
	}
	// using 1200 of 2048: does not fit; reclaiming the shortfall makes it fit
	total, free, used := uint64(2048*mib), uint64(848*mib), uint64(1200*mib)
	s := imageShortfall(total, free, used)
	if s == 0 {
		t.Fatal("does not fit, but no shortfall")
	}
	if imageShortfall(total, free+s, used-s) != 0 {
		t.Errorf("after reclaiming %d KiB it should fit", s)
	}
	if imageShortfall(total, free+s-mib, used-s+mib) == 0 {
		t.Errorf("a MiB less than the shortfall should not fit")
	}
}
