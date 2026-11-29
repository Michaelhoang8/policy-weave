package engine

import (
	"errors"
	"net/netip"
)

func validateNetwork(value map[string]any) error {
	network, err := object(value, []string{"ip_protocol", "from_port", "to_port"}, "cidr_ipv4", "cidr_ipv6")
	if err != nil {
		return err
	}
	protocol, err := text(network["ip_protocol"])
	if err != nil {
		return err
	}
	valid := map[string]bool{"tcp": true, "6": true, "udp": true, "17": true, "icmp": true, "1": true, "icmpv6": true, "58": true, "-1": true}
	if !valid[protocol] {
		return errors.New("unsupported network protocol")
	}
	count := 0
	for _, key := range []string{"cidr_ipv4", "cidr_ipv6"} {
		if item, ok := network[key]; ok {
			value, err := text(item)
			if err != nil {
				return err
			}
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix.String() != prefix.Masked().String() || (key == "cidr_ipv4") != prefix.Addr().Is4() {
				return errors.New("canonical CIDR required")
			}
			count++
		}
	}
	if count != 1 {
		return errors.New("exactly one CIDR required")
	}
	lo, err := integer(network["from_port"], -1, 65535)
	if err != nil {
		return err
	}
	hi, err := integer(network["to_port"], -1, 65535)
	if err != nil {
		return err
	}
	if protocol == "tcp" || protocol == "6" || protocol == "udp" || protocol == "17" {
		if lo < 0 || lo > hi {
			return errors.New("ordered TCP/UDP interval required")
		}
	}
	return nil
}
