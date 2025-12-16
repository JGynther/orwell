use std::fmt;

pub enum EtherType {
    IPv4,
    IPv6,
    ARP,
    Unknown(u16),
}

impl From<u16> for EtherType {
    fn from(value: u16) -> Self {
        match value {
            0x0800 => EtherType::IPv4,
            0x86DD => EtherType::IPv6,
            0x0806 => EtherType::ARP,
            x => EtherType::Unknown(x),
        }
    }
}

impl fmt::Display for EtherType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            EtherType::IPv4 => "IPv4",
            EtherType::IPv6 => "IPv6",
            EtherType::ARP => "ARP",
            EtherType::Unknown(_) => "Unknown",
        }
        .fmt(f)
    }
}

pub enum Protocol {
    ICMP,
    TCP,
    UDP,
    Unknown(u8),
}

impl From<u8> for Protocol {
    fn from(value: u8) -> Self {
        match value {
            1 => Protocol::ICMP,
            6 => Protocol::TCP,
            17 => Protocol::UDP,
            x => Protocol::Unknown(x),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Protocol::ICMP => "ICMP",
            Protocol::TCP => "TCP",
            Protocol::UDP => "UDP",
            Protocol::Unknown(_) => "Unknown",
        }
        .fmt(f)
    }
}

pub struct IPv4([u8; 4]);

impl From<&[u8]> for IPv4 {
    fn from(bytes: &[u8]) -> Self {
        Self([bytes[0], bytes[1], bytes[2], bytes[3]])
    }
}

impl fmt::Display for IPv4 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // This allocates a String and then uses String's fmt to handle e.g. padding
        format!("{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3]).fmt(f)
    }
}

pub struct Packet {
    pub ether_type: EtherType,
    pub protocol: Protocol,
    pub source_ip: IPv4,
    pub destination_ip: IPv4,
}

impl Packet {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 14 {
            return None;
        }

        // Ethernet header      14 byte
        // 0-5      dest mac     6 byte
        // 6-11     src mac      6 byte
        // 12-13    type         2 byte
        // 14..     payload
        let ether_bytes = u16::from_be_bytes([data[12], data[13]]);
        let ether_type = EtherType::from(ether_bytes);
        let ether_payload = &data[14..];

        // Only continue with ipv4 packets for now
        match ether_type {
            EtherType::IPv4 => {}
            EtherType::IPv6 | EtherType::ARP | EtherType::Unknown(_) => {
                println!("Skipping");
                return None;
            }
        }

        if ether_payload.len() < 20 {
            return None;
        }

        // IP header                    >= 20 byte
        // 0        version + length        1 byte
        // 9        protocol                1 byte
        // 12-15    source ip               4 byte
        // 16-19    destination ip          4 byte
        // length.. payload
        let ip_header_words = (ether_payload[0] & 0b1111) * 4; // 32-bit words
        let ip_header_length = ip_header_words as usize;
        let protocol = Protocol::from(ether_payload[9]);
        let source_ip = IPv4::from(&ether_payload[12..16]); // [12,16)
        let destination_ip = IPv4::from(&ether_payload[16..20]); // [16, 20)
        let ip_payload = &ether_payload[ip_header_length..];

        Some(Packet {
            ether_type,
            protocol,
            source_ip,
            destination_ip,
        })
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:>4}/{:<4}  {:<15}  →   {}",
            self.ether_type, self.protocol, self.source_ip, self.destination_ip
        )
    }
}
