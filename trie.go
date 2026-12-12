package guard_bouncer

import "net/netip"

type trieNode struct {
	children [2]*trieNode
	hasRule  bool
	rule     BlockRule
}

// cidrTrie is a Yaegi-safe, stdlib-only bitwise binary trie for IPv4 and IPv6 prefixes.
// It is built during snapshot updates and read lock-free in ServeHTTP with O(32)/O(128) lookup.
type cidrTrie struct {
	root4 *trieNode
	root6 *trieNode
}

func newCIDRTrie() *cidrTrie {
	return &cidrTrie{}
}

// Insert adds a masked prefix and its BlockRule into the trie.
func (t *cidrTrie) Insert(prefix netip.Prefix, rule BlockRule) {
	if !prefix.IsValid() {
		return
	}
	prefix = prefix.Masked()
	addr := prefix.Addr().Unmap()
	bits := prefix.Bits()

	if addr.Is4() {
		if t.root4 == nil {
			t.root4 = &trieNode{}
		}
		b4 := addr.As4()
		insertBits(t.root4, b4[:], bits, rule)
	} else if addr.Is6() {
		if t.root6 == nil {
			t.root6 = &trieNode{}
		}
		b16 := addr.As16()
		insertBits(t.root6, b16[:], bits, rule)
	}
}

func insertBits(root *trieNode, raw []byte, bits int, rule BlockRule) {
	cur := root
	for i := 0; i < bits; i++ {
		bit := (raw[i>>3] >> uint(7-(i&7))) & 1
		if cur.children[bit] == nil {
			cur.children[bit] = &trieNode{}
		}
		cur = cur.children[bit]
	}
	cur.hasRule = true
	cur.rule = rule
}

// Lookup finds the most specific non-expired BlockRule matching addr without heap allocations.
func (t *cidrTrie) Lookup(addr netip.Addr, nowUnix int64) (BlockRule, bool) {
	if t == nil || !addr.IsValid() {
		return BlockRule{}, false
	}
	addr = addr.Unmap()

	if addr.Is4() {
		if t.root4 == nil {
			return BlockRule{}, false
		}
		b4 := addr.As4()
		return lookupBits(t.root4, b4[:], 32, nowUnix)
	}
	if addr.Is6() {
		if t.root6 == nil {
			return BlockRule{}, false
		}
		b16 := addr.As16()
		return lookupBits(t.root6, b16[:], 128, nowUnix)
	}
	return BlockRule{}, false
}

func lookupBits(cur *trieNode, raw []byte, maxBits int, nowUnix int64) (BlockRule, bool) {
	var best BlockRule
	found := false
	if cur.hasRule && !isExpired(cur.rule, nowUnix) {
		best = cur.rule
		found = true
	}

	for i := 0; i < maxBits; i++ {
		bit := (raw[i>>3] >> uint(7-(i&7))) & 1
		cur = cur.children[bit]
		if cur == nil {
			break
		}
		if cur.hasRule && !isExpired(cur.rule, nowUnix) {
			best = cur.rule
			found = true
		}
	}
	return best, found
}

// Contains returns true if addr matches any prefix stored in the trie without heap allocations.
func (t *cidrTrie) Contains(addr netip.Addr) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()

	if addr.Is4() {
		if t.root4 == nil {
			return false
		}
		b4 := addr.As4()
		return containsBits(t.root4, b4[:], 32)
	}
	if addr.Is6() {
		if t.root6 == nil {
			return false
		}
		b16 := addr.As16()
		return containsBits(t.root6, b16[:], 128)
	}
	return false
}

func containsBits(cur *trieNode, raw []byte, maxBits int) bool {
	if cur.hasRule {
		return true
	}
	for i := 0; i < maxBits; i++ {
		bit := (raw[i>>3] >> uint(7-(i&7))) & 1
		cur = cur.children[bit]
		if cur == nil {
			return false
		}
		if cur.hasRule {
			return true
		}
	}
	return false
}
