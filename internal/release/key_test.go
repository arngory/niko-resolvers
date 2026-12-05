package release

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
)

// keys/resolvers.pub is a minisign Ed25519 public key, and the key of epoch 1 in docs/RELEASES.md §3.5: two lines,
// the comment naming the key ID, then base64("Ed" ‖ key number, little-endian ‖ 32-byte public key), the key ID being
// that number in 16 upper-case hex digits. The key is not repeated here: the table is the reference.
func TestPublicKey(t *testing.T) {
	b, err := os.ReadFile("../../keys/resolvers.pub")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 2 || !strings.HasSuffix(string(b), "\n") {
		t.Fatalf("keys/resolvers.pub: two lines, each ending in a newline:\n%s", b)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(lines[1])
	if err != nil || len(raw) != 42 || string(raw[:2]) != "Ed" {
		t.Fatalf("not a minisign Ed25519 public key: %d bytes, %v", len(raw), err)
	}
	id := fmt.Sprintf("%016X", binary.LittleEndian.Uint64(raw[2:10]))
	if lines[0] != "untrusted comment: minisign public key "+id {
		t.Errorf("the comment %q does not name the key's ID %s", lines[0], id)
	}
	doc, err := os.ReadFile("../../docs/RELEASES.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "| 1 | `"+id+"` | `"+lines[1]+"` |") {
		t.Errorf("docs/RELEASES.md §3.5 does not list key %s for epoch 1", id)
	}
}
