package dev.lanshi.aiops.domain.network;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class IpAddressesTest {

    @Test
    void normalizesIpv4AndIpv6Addresses() {
        assertThat(IpAddresses.normalizeAddress(" 203.0.113.10 "))
            .isEqualTo("203.0.113.10");
        assertThat(IpAddresses.normalizeAddress("2001:0DB8:0:0:0:0:0:1"))
            .isEqualTo("2001:db8::1");
        assertThat(IpAddresses.normalizeAddress("::1")).isEqualTo("::1");
        assertThat(IpAddresses.normalizeAddress("::")).isEqualTo("::");
        assertThatThrownBy(() -> IpAddresses.normalizeAddress("203.0.113.256"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IpAddresses.normalizeAddress("example.com"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IpAddresses.normalizeAddress("203.0.113"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void normalizesCidrAndMasksHostBits() {
        assertThat(IpAddresses.normalizeCidr("203.0.113.55/24"))
            .isEqualTo("203.0.113.0/24");
        assertThat(IpAddresses.normalizeCidr("10.0.0.1/32"))
            .isEqualTo("10.0.0.1/32");
        assertThat(IpAddresses.normalizeCidr("2001:db8:1:2::5/64"))
            .isEqualTo("2001:db8:1:2::/64");
        assertThatThrownBy(() -> IpAddresses.normalizeCidr("10.0.0.1/33"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IpAddresses.normalizeCidr("10.0.0.1"))
            .isInstanceOf(IllegalArgumentException.class);
    }
}
