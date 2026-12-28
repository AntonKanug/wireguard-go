package tun

import tstun "github.com/tailscale/wireguard-go/tun"

func checksum(b []byte, initial uint64) uint16 {
	// Fold the entire upstream seed before passing it to the 16-bit API.
	for initial > 0xffff {
		initial = (initial >> 16) + (initial & 0xffff)
	}
	return tstun.Checksum(b, uint16(initial))
}

// All callers use the partial sum as a seed for checksum. Folding it early
// preserves the final result, including for an empty payload.
func pseudoHeaderChecksumNoFold(protocol uint8, srcAddr, dstAddr []byte, totalLen uint16) uint64 {
	return uint64(tstun.PseudoHeaderChecksum(protocol, srcAddr, dstAddr, totalLen))
}
