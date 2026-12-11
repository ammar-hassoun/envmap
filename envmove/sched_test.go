package main

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// /proc/schedstat of the AlmaLinux 10.2 system on 9 December 2026: after CPU1
// was brought back by hand (no domain at all), and after the domains were
// rebuilt through a cpuset partition.
const schedBroken = `version 17
timestamp 4296424519
cpu0 0 0 0 0 0 0 211255985888 104549435656 1005068
cpu1 0 0 0 0 0 0 31782580021 9124183232 115331
`

const schedMended = `version 17
timestamp 4296430123
cpu0 0 0 0 0 0 0 211300000000 104560000000 1005100
domain0 MC 3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
cpu1 0 0 0 0 0 0 31790000000 9125000000 115340
domain0 MC 3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
`

func TestDomainless(t *testing.T) {
	two := map[int]bool{0: true, 1: true}
	if got := domainless(schedBroken, two); !reflect.DeepEqual(got, []int{0, 1}) {
		t.Errorf("broken: %v", got)
	}
	if got := domainless(schedMended, two); len(got) != 0 {
		t.Errorf("mended: %v", got)
	}
	// only the processors asked about count
	if got := domainless(schedBroken, map[int]bool{1: true}); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("one asked: %v", got)
	}
	// a processor the schedstat does not list is in no domain either
	if got := domainless(schedMended, map[int]bool{0: true, 1: true, 2: true}); !reflect.DeepEqual(got, []int{2}) {
		t.Errorf("unlisted: %v", got)
	}
}

func TestShouldBeInDomains(t *testing.T) {
	keys := func(m map[int]bool) []int { return domainless("", m) } // every key, in order
	for _, c := range []struct {
		online, eff, isolated string
		want                  []int
	}{
		{"0-1", "0-1", "", []int{0, 1}},
		{"0-1", "", "", []int{0, 1}},       // cgroup v1: every online processor
		{"0-1", "0-1", "1", nil},           // one left: a single processor has no domain
		{"0-1", "0", "", nil},              // a partition holds CPU1
		{"0-3", "0-2", "", []int{0, 1, 2}}, // CPU3 in a partition of its own
		{"0-3", "0-3", "2,3", []int{0, 1}}, // isolcpus
		{"0", "0", "", nil},
	} {
		if got := keys(shouldBeInDomains(c.online, c.eff, c.isolated)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestPartitionCPU(t *testing.T) {
	if c, ok := partitionCPU(map[int]bool{0: true, 1: true, 3: true}); !ok || c != 3 {
		t.Errorf("%d %v", c, ok)
	}
	if _, ok := partitionCPU(map[int]bool{0: true}); ok {
		t.Error("the root's last processor lent away")
	}
}

func TestSchedWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, kvm, sched := read("snap.go"), read("kvm_linux.go"), read("sched_linux.go")
	// before the freeze, with the other refusals, before /dev/snapshot is opened
	if !regexp.MustCompile(`if err := kvmRefusal\(\); err != nil \{\s+return err\s+\}\s+if err := schedReady\(\); err != nil \{\s+return err\s+\}`).MatchString(snap) {
		t.Error("snap.go does not mend the scheduling domains before the freeze")
	}
	if i, j := strings.Index(snap, "schedReady()"), strings.Index(snap, `syscall.Open("/dev/snapshot"`); i < 0 || j < 0 || i > j {
		t.Error("snap.go mends the domains after /dev/snapshot is opened, or not at all")
	}
	// after a processor is brought back by hand
	if !regexp.MustCompile(`defer func\(\) \{\s+if back \{\s+schedMend\(\)`).MatchString(kvm) ||
		!regexp.MustCompile(`brought online again\\n", c\)\s+back = true`).MatchString(kvm) {
		t.Error("cpusBack does not rebuild the domains for a processor it brought back")
	}
	// the moment's partition is made, then ended, and only then removed
	mk, root, member := strings.Index(sched, "os.Mkdir(dir"), strings.Index(sched, `[]byte("root")`), strings.Index(sched, `[]byte("member")`)
	if mk < 0 || root < mk || member < root {
		t.Error("rebuildDomains does not make the partition and end it, in that order")
	}
	if !regexp.MustCompile(`\[\]byte\("0"\), 0o200\); err != nil \{[^}]*\}\s+if err := os.WriteFile\(f, \[\]byte\("1"\)`).MatchString(sched) {
		t.Error("rebuildDomains on cgroup v1 does not switch load balancing off and on")
	}
	// what decides is the schedstat read again, not the rebuild's own word
	if n := strings.Count(sched, "if left := schedHoles(); len(left) > 0 {"); n != 2 {
		t.Errorf("%d places judge the rebuild by reading the domains again; schedReady and schedMend both must", n)
	}
}
