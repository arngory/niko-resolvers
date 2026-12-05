package release

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
)

// The key of epoch 1, as docs/RELEASES.md §3.5 lists it.
const (
	keyID1  = "7680551645ED98B5"
	keyPub1 = "RWS1mO1FFlWAdq8Y9864EFHkBHhA3Mahw/ozTum2XujWOHJ+SFRiNW21"
)

// keys/resolvers.pub is a minisign Ed25519 public key whose ID is the table's: two lines, the comment naming the
// ID, then base64("Ed" ‖ key number, little-endian ‖ 32-byte public key).
func TestPublicKey(t *testing.T) {
	b, err := os.ReadFile("../../keys/resolvers.pub")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "untrusted comment: minisign public key "+keyID1 || lines[1] != keyPub1 {
		t.Fatalf("keys/resolvers.pub is not the key of the table:\n%s", b)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(lines[1])
	if err != nil || len(raw) != 42 || string(raw[:2]) != "Ed" {
		t.Fatalf("not a minisign Ed25519 public key: %d bytes, %v", len(raw), err)
	}
	if id := fmt.Sprintf("%016X", binary.LittleEndian.Uint64(raw[2:10])); id != keyID1 {
		t.Errorf("key ID %s, the table says %s", id, keyID1)
	}
	doc, err := os.ReadFile("../../docs/RELEASES.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "| 1 | `"+keyID1+"` | `"+keyPub1+"` |") {
		t.Error("docs/RELEASES.md §3.5 does not list this key for epoch 1")
	}
}
