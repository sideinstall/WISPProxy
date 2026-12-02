package mdns

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestQueryPacket(t *testing.T) {
	q, ok := question(remotePairing, dnsmessage.TypePTR)
	if !ok {
		t.Fatal("question")
	}
	got, err := queryPacket(0x1234, q)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x12, 0x34, // ID
		0x00, 0x00, // a standard query
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // one question, no records
		14, '_', 'r', 'e', 'm', 'o', 't', 'e', 'p', 'a', 'i', 'r', 'i', 'n', 'g',
		4, '_', 't', 'c', 'p',
		5, 'l', 'o', 'c', 'a', 'l',
		0,
		0x00, 0x0c, // PTR
		0x00, 0x01, // IN, no unicast-response bit
	}
	if !bytes.Equal(got, want) {
		t.Errorf("query\n got % x\nwant % x", got, want)
	}

	qs := ptrQuestions()
	if len(qs) != len(services) {
		t.Fatalf("%d PTR questions", len(qs))
	}
	for i, q := range qs {
		if q.Name.String() != services[i] || q.Type != dnsmessage.TypePTR || q.Class != dnsmessage.ClassINET {
			t.Errorf("question %d: %v", i, q)
		}
	}
}

const testID = 0x4d53

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

// response builds what a responder sends for a legacy unicast query.
func response(t *testing.T, id uint16, build func(b *dnsmessage.Builder)) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, Authoritative: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: name(remotePairing), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	build(&b)
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func hdr(n string) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: name(n), Class: dnsmessage.ClassINET, TTL: 10}
}

// flush is the cache-flush bit some responders set on unique records.
func flush(n string) dnsmessage.ResourceHeader {
	h := hdr(n)
	h.Class |= 0x8000
	return h
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// cannedResponse holds an iPhone under two services, an Apple TV waiting to
// be paired, an iPad on a CGNAT address, an iPad on a public address, a
// service nobody asked about, and a record going away.
func cannedResponse(t *testing.T, id uint16) []byte {
	return response(t, id, func(b *dnsmessage.Builder) {
		must(t, b.StartAnswers())
		for _, ptr := range []struct{ svc, inst string }{
			{remotePairing, "6F3A2B9C._remotepairing._tcp.local."},
			{remotePairing, "public-ipad._remotepairing._tcp.local."},
			{remotePairing, "tail-ipad._remotepairing._tcp.local."},
			{manualPairing, "Living Room._remotepairing-manual-pairing._tcp.local."},
			{mobdev2, "a8:5c:2c:00:11:22@fe80::aa5c:2cff:fe00:1122._apple-mobdev2._tcp.local."},
			{"_ssh._tcp.local.", "box._ssh._tcp.local."},
		} {
			must(t, b.PTRResource(hdr(ptr.svc), dnsmessage.PTRResource{PTR: name(ptr.inst)}))
		}
		goodbye := hdr(remotePairing)
		goodbye.TTL = 0
		must(t, b.PTRResource(goodbye, dnsmessage.PTRResource{PTR: name("gone._remotepairing._tcp.local.")}))

		must(t, b.StartAdditionals())
		srv := func(inst, target string) {
			must(t, b.SRVResource(flush(inst), dnsmessage.SRVResource{Port: 49152, Target: name(target)}))
		}
		// Names compare without case.
		srv("6f3a2b9c._REMOTEPAIRING._tcp.local.", "Jos-iPhone.local.")
		srv("a8:5c:2c:00:11:22@fe80::aa5c:2cff:fe00:1122._apple-mobdev2._tcp.local.", "Jos-iPhone.local.")
		srv("public-ipad._remotepairing._tcp.local.", "Public-iPad.local.")
		srv("tail-ipad._remotepairing._tcp.local.", "Tail-iPad.local.")
		srv("Living Room._remotepairing-manual-pairing._tcp.local.", "AppleTV-7.local.")
		must(t, b.TXTResource(flush("6F3A2B9C._remotepairing._tcp.local."), dnsmessage.TXTResource{TXT: []string{"identifier=6F3A2B9C", "ver=2"}}))
		must(t, b.TXTResource(flush("tail-ipad._remotepairing._tcp.local."), dnsmessage.TXTResource{TXT: []string{"model=iPad13,4"}}))
		must(t, b.TXTResource(flush("Living Room._remotepairing-manual-pairing._tcp.local."),
			dnsmessage.TXTResource{TXT: []string{"Name=Living Room", "name=ignored", "model=AppleTV14,1", "flag"}}))
		a := func(host string, ip ...byte) {
			must(t, b.AResource(flush(host), dnsmessage.AResource{A: [4]byte(ip)}))
		}
		a("jos-iphone.local.", 192, 168, 1, 30)
		a("Public-iPad.local.", 17, 1, 2, 3)
		a("Tail-iPad.local.", 100, 80, 1, 2)
		a("AppleTV-7.local.", 192, 168, 1, 31)
		must(t, b.AAAAResource(flush("Jos-iPhone.local."), dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("fe80::aa5c:2cff:fe00:1122").As16()}))
	})
}

func dev(ip, name, os string) Device { return Device{IP: netip.MustParseAddr(ip), Name: name, OS: os} }

func TestParseResponse(t *testing.T) {
	rec := newRecords()
	if !rec.add(cannedResponse(t, testID), testID) {
		t.Fatal("response not taken")
	}
	want := []Device{
		dev("192.168.1.30", "Jos-iPhone", "iOS"),
		dev("100.80.1.2", "Tail-iPad", "iOS"),
		dev("192.168.1.31", "Living Room", "tvOS"),
	}
	if got := rec.devices(); !reflect.DeepEqual(got, want) {
		t.Errorf("devices\n got %+v\nwant %+v", got, want)
	}
	if qs := rec.missing(); len(qs) != 2 {
		// Public-iPad and the mobdev2 instance have no TXT.
		t.Errorf("follow-ups %v", qs)
	}

	// Another query's answers, and queries, are ignored.
	other := newRecords()
	if other.add(cannedResponse(t, testID+1), testID) || len(other.devices()) != 0 {
		t.Error("took a response to another query")
	}
	q, _ := question(remotePairing, dnsmessage.TypePTR)
	query, _ := queryPacket(testID, q)
	if other.add(query, testID) {
		t.Error("took a query")
	}
}

func TestFollowUps(t *testing.T) {
	rec := newRecords()
	rec.add(response(t, testID, func(b *dnsmessage.Builder) {
		must(t, b.StartAnswers())
		must(t, b.PTRResource(hdr(remotePairing), dnsmessage.PTRResource{PTR: name("6F3A2B9C._remotepairing._tcp.local.")}))
	}), testID)
	inst := name("6F3A2B9C._remotepairing._tcp.local.")
	want := []dnsmessage.Question{
		{Name: inst, Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET},
		{Name: inst, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
	}
	if got := rec.missing(); !reflect.DeepEqual(got, want) {
		t.Errorf("after PTR: %v", got)
	}

	rec.add(response(t, testID, func(b *dnsmessage.Builder) {
		must(t, b.StartAnswers())
		must(t, b.SRVResource(hdr("6F3A2B9C._remotepairing._tcp.local."), dnsmessage.SRVResource{Port: 49152, Target: name("Jos-iPhone.local.")}))
		must(t, b.TXTResource(hdr("6F3A2B9C._remotepairing._tcp.local."), dnsmessage.TXTResource{TXT: []string{""}}))
	}), testID)
	want = []dnsmessage.Question{{Name: name("Jos-iPhone.local."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	if got := rec.missing(); !reflect.DeepEqual(got, want) {
		t.Errorf("after SRV: %v", got)
	}
	if len(rec.devices()) != 0 {
		t.Error("a device without an address")
	}

	rec.add(response(t, testID, func(b *dnsmessage.Builder) {
		must(t, b.StartAnswers())
		must(t, b.AResource(hdr("Jos-iPhone.local."), dnsmessage.AResource{A: [4]byte{10, 0, 0, 7}}))
	}), testID)
	if got := rec.missing(); len(got) != 0 {
		t.Errorf("after A: %v", got)
	}
	if got := rec.devices(); !reflect.DeepEqual(got, []Device{dev("10.0.0.7", "Jos-iPhone", "iOS")}) {
		t.Errorf("devices %+v", got)
	}
}

// dnsmessage refuses a dot inside a label, which mDNS instance names may
// have; that record is skipped and the rest still read.
func TestSkipsUnreadableRecord(t *testing.T) {
	msg := []byte{
		0x4d, 0x53, 0x84, 0x00, // ID, an authoritative response
		0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // two answers
		// A for "a.b" (one label) at 192.168.1.40.
		3, 'a', '.', 'b', 0,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 192, 168, 1, 40,
		// A for "x.local." at 192.168.1.41.
		1, 'x', 5, 'l', 'o', 'c', 'a', 'l', 0,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x04, 192, 168, 1, 41,
	}
	rec := newRecords()
	rec.add(msg, testID)
	if got := rec.a["x.local."]; len(rec.a) != 1 || !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("192.168.1.41")}) {
		t.Errorf("records %+v", rec.a)
	}
}

func TestOS(t *testing.T) {
	cases := []struct{ svc, model, want string }{
		{remotePairing, "", "iOS"},
		{mobdev2, "", "iOS"},
		{remotePairing, "AppleTV14,1", "tvOS"},
		{manualPairing, "AppleTV11,1", "tvOS"},
		{manualPairing, "RealityDevice14,1", "visionOS"},
		{manualPairing, "", ""},
		{manualPairing, "iPad16,3", "iOS"},
		{remotePairing, "Mac14,2", "macOS"},
	}
	for _, c := range cases {
		if got := osFor(c.svc, c.model); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.svc, c.model, got, c.want)
		}
	}
}

func TestBrowserCachesAndSerializes(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	b := NewBrowser()
	b.browse = func(ctx context.Context, wait time.Duration) ([]Device, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		return []Device{dev("192.168.1.30", "Jos-iPhone", "iOS")}, nil
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if d, err := b.Devices(context.Background()); err != nil || len(d) != 1 {
				t.Errorf("devices %v %v", d, err)
			}
		})
	}
	wg.Wait()
	if calls != 1 {
		t.Errorf("%d browses for 5 concurrent calls", calls)
	}

	b.at = time.Now().Add(-DefaultTTL)
	b.browse = func(context.Context, time.Duration) ([]Device, error) {
		calls++
		return nil, errors.New("no interface")
	}
	for range 2 {
		if _, err := b.Devices(context.Background()); err == nil {
			t.Error("error not reported")
		}
	}
	if calls != 2 {
		t.Errorf("%d browses after the result expired; the failure should be cached too", calls)
	}

	// A caller waiting for a browse in progress gives up with its context.
	b.lock <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.Devices(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting caller: %v", err)
	}
	<-b.lock
}

// Resolve asks for each name's A and AAAA records with the
// unicast-response bit, once per name whatever its case.
func TestResolveQuestions(t *testing.T) {
	const page = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0.local"
	l := newLookup([]string{page, strings.ToUpper(page) + ".", "other.local"})
	want := []dnsmessage.Question{
		{Name: name(page + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET | unicastResponse},
		{Name: name(page + "."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET | unicastResponse},
		{Name: name("other.local."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET | unicastResponse},
		{Name: name("other.local."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET | unicastResponse},
	}
	if !reflect.DeepEqual(l.questions, want) {
		t.Fatalf("questions %v", l.questions)
	}
	msg, err := queryPacket(testID, l.questions[1])
	if err != nil {
		t.Fatal(err)
	}
	// AAAA, class IN with the top bit set.
	if tail := msg[len(msg)-4:]; !bytes.Equal(tail, []byte{0x00, 0x1c, 0x80, 0x01}) {
		t.Errorf("question type and class % x", tail)
	}
}

// addrResponse answers for a page's mDNS names: an A record in the
// answers, an AAAA among the additional records, a record going away and
// a name nobody asked about.
func addrResponse(t *testing.T, id uint16) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, Authoritative: true})
	must(t, b.StartAnswers())
	must(t, b.AResource(flush("0F1E2D3C-4b5a-6978-8796-a5b4c3d2e1f0.local."), dnsmessage.AResource{A: [4]byte{192, 0, 2, 23}}))
	must(t, b.AResource(hdr("someone-else.local."), dnsmessage.AResource{A: [4]byte{192, 0, 2, 99}}))
	goodbye := hdr("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0.local.")
	goodbye.TTL = 0
	must(t, b.AResource(goodbye, dnsmessage.AResource{A: [4]byte{192, 0, 2, 98}}))
	must(t, b.StartAdditionals())
	must(t, b.AAAAResource(flush("9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d.local."), dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("fe80::1234").As16()}))
	must(t, b.AAAAResource(flush("9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d.local."), dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::23").As16()}))
	msg, err := b.Finish()
	must(t, err)
	return msg
}

func TestResolveAnswers(t *testing.T) {
	first, second := "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0.local", "9A8B7C6D-5E4F-4A3B-9C2D-1E0F9A8B7C6D.local"
	// Another query's response, and a query, are ignored.
	l := newLookup([]string{first, second})
	if l.add(addrResponse(t, testID+1), testID, "en0") || len(l.found) != 0 {
		t.Errorf("took another query's response: %v", l.found)
	}
	query, _ := queryPacket(testID, l.questions[0])
	if l.add(query, testID, "en0") || len(l.found) != 0 {
		t.Errorf("took a query: %v", l.found)
	}
	// The response to this query, keyed by the names as given; link-local
	// addresses get the interface's zone.
	if !l.add(addrResponse(t, testID), testID, "en0") {
		t.Error("not done with an address for each name")
	}
	want := map[string][]netip.Addr{
		first:  {netip.MustParseAddr("192.0.2.23")},
		second: {netip.MustParseAddr("fe80::1234%en0"), netip.MustParseAddr("2001:db8::23")},
	}
	if !reflect.DeepEqual(l.found, want) {
		t.Errorf("found %v", l.found)
	}

	// An ordinary mDNS response (ID 0) counts too; a name still missing
	// keeps the lookup going.
	l = newLookup([]string{first, "missing.local"})
	if l.add(addrResponse(t, 0), testID, "en0") {
		t.Error("done without an address for missing.local")
	}
	if got := l.found[first]; len(l.found) != 1 || len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.23") {
		t.Errorf("found %v", l.found)
	}
}
