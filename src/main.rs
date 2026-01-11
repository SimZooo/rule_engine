use std::{
    fs::File,
    io::BufReader,
    path::{Path, PathBuf},
};

use serde::Deserialize;

#[derive(PartialEq, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ConditionType {
    StartsWith,
    OffsetEq,
    ConditionalEq,
}

#[derive(Deserialize, Debug)]
#[serde(untagged)]
pub enum ConditionValue {
    String(String),
    Bytes(Vec<u8>),
    StringList(Vec<String>),
    ByteList(Vec<Vec<u8>>),
}

#[derive(Deserialize, Debug)]
pub struct OffsetValue {
    value: ConditionValue,
    offset: usize,
}

#[derive(Deserialize, Debug)]
#[serde(tag = "condition_type", rename_all = "snake_case")]
pub enum Condition {
    StartsWith {
        value: ConditionValue,
    },
    OffsetEq {
        value: ConditionValue,
        offset: usize,
    },
    OffsetEqExact {
        value: ConditionValue,
        offset: usize,
    },
    ConditionalEq {
        when: OffsetValue,
        then: OffsetValue,
    },
    OffsetBitsEq {
        value: ConditionValue,
        offset: usize,
        length: usize,
    },
}

// Transfer condition matching to Condition
impl Condition {
    pub fn matches(&self, bytes: &Vec<u8>) -> bool {
        match self {
            Condition::StartsWith { value } => match value {
                ConditionValue::String(s) => bytes.starts_with(s.as_bytes()),

                ConditionValue::Bytes(bts) => bts.iter().any(|b| bytes.starts_with(&[*b])),

                ConditionValue::StringList(list) => {
                    list.iter().any(|s| bytes.starts_with(s.as_bytes()))
                }

                ConditionValue::ByteList(list) => list.iter().any(|b| bytes.starts_with(b)),
            },
            Condition::OffsetEq { value, offset } => {
                let bytes = &bytes[*offset..];
                matches_value(bytes, value)
            }
            Condition::OffsetEqExact { value, offset } => match value {
                ConditionValue::Bytes(bts) => {
                    let bytes = &bytes[*offset..*offset + bts.len()];
                    bytes == bts
                }
                _ => false,
            },
            Condition::ConditionalEq { when, then } => {
                if when.offset >= bytes.len() {
                    return false;
                }

                let when_slice = &bytes[when.offset..];

                // IF condition is not matched → condition passes
                if !matches_value(when_slice, &when.value) {
                    return true;
                }

                // IF matched → THEN must match
                if then.offset >= bytes.len() {
                    println!("If -> then failed");
                    return false;
                }

                let then_slice = &bytes[then.offset..];

                matches_value(then_slice, &then.value)
            }
            Condition::OffsetBitsEq {
                value,
                offset,
                length,
            } => {
                let field = bit_array_to_u64(bytes, *offset, *length);
                match value {
                    ConditionValue::Bytes(bits) => {
                        let bits_field = bits_to_u64(&bits[..]);
                        bits_field == field
                    }
                    ConditionValue::String(s) => {
                        let bits: Vec<u8> = s.chars().map(|c| c as u8).collect();
                        field == bit_array_to_u64(&bits[..], 0, bits.len())
                    }
                    ConditionValue::ByteList(byte_list) => byte_list.iter().any(|bits| {
                        let bits_field = bits_to_u64(&bits[..]);
                        bits_field == field
                    }),
                    ConditionValue::StringList(string_list) => string_list.iter().any(|s| {
                        let bits: Vec<u8> = s.chars().map(|c| c as u8).collect();
                        field == bit_array_to_u64(&bits[..], 0, bits.len())
                    }),
                }
            }
        }
    }
}

fn bit_array_to_u64(bytes: &[u8], offset: usize, length: usize) -> u64 {
    let start_byte = offset / 8;
    let end_byte = (offset + length + 7) / 8;
    let bytes = &bytes[start_byte..end_byte];
    let mut acc: u64 = 0;
    for &b in bytes {
        acc = (acc << 8) | b as u64;
    }
    let total_bits = bytes.len() * 8;
    let shift = total_bits - (offset % 8) - length;
    (acc >> shift) & ((1 << length) - 1)
}

fn bits_to_u64(bits: &[u8]) -> u64 {
    let mut v = 0u64;
    for &bit in bits {
        debug_assert!(bit == 0 || bit == 1);
        v = (v << 1) | bit as u64;
    }
    v
}

fn matches_value(bytes: &[u8], value: &ConditionValue) -> bool {
    match value {
        ConditionValue::String(s) => bytes.starts_with(s.as_bytes()),
        ConditionValue::Bytes(bts) => bytes.starts_with(bts),
        ConditionValue::StringList(list) => list.iter().any(|s| bytes.starts_with(s.as_bytes())),
        ConditionValue::ByteList(list) => list.iter().any(|b| bytes.starts_with(b)),
    }
}

#[derive(Deserialize, Debug)]
pub struct Rule {
    protocol: String,
    conditions: Vec<Condition>,
}

pub struct RuleEngine {
    pub rule_registry: RuleRegistry,
}

impl RuleEngine {
    fn new() -> Self {
        let rules_folder = Path::new("src/rules");
        let rules: Vec<PathBuf> = rules_folder
            .read_dir()
            .unwrap()
            .into_iter()
            .map(|f| {
                let f = f.unwrap();
                println!("Loading rule: {}", f.file_name().to_string_lossy());
                return f.path();
            })
            .collect();
        let rule_registry: RuleRegistry = rules
            .iter()
            .filter_map(|rule| {
                let reader = BufReader::new(File::open(rule).expect("Failed to open rule file"));
                match serde_yaml::from_reader(reader) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        eprintln!(
                            "Something went wrong when reading rule {}: {e}",
                            rule.file_name().unwrap().to_string_lossy()
                        );
                        None
                    }
                }
            })
            .collect();

        Self {
            rule_registry: rule_registry,
        }
    }

    fn dissect_packet(&self, packet: &Vec<u8>) -> Vec<String> {
        let mut predictions = vec![];
        for rule in &self.rule_registry {
            let mut rule_matches = true;

            for condition in &rule.conditions {
                if !condition.matches(&packet) {
                    rule_matches = false;
                    break;
                }
            }
            if rule_matches {
                predictions.push(rule.protocol.clone());
            }
        }
        predictions
    }
}

pub type RuleRegistry = Vec<Rule>;

pub fn sample_packets() -> Vec<Vec<u8>> {
    let mut packets: Vec<Vec<u8>> = Vec::new();

    /* ===================== DNS ===================== */

    // DNS query: A record for "a."
    packets.push(vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ]);

    // DNS response with answer
    packets.push(vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, b'a', 0x00,
        0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00,
        0x04, 127, 0, 0, 1,
    ]);

    // DNS NXDOMAIN
    packets.push(vec![
        0x56, 0x78, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'f', b'o',
        b'o', 0x00, 0x00, 0x01, 0x00, 0x01,
    ]);

    /* ===================== DHCP ===================== */

    packets.push(dhcp_packet(1)); // DISCOVER
    packets.push(dhcp_packet(3)); // REQUEST
    packets.push(dhcp_reply(2)); // OFFER

    /* ===================== HTTP ===================== */

    packets.push(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec());

    packets.push(
        b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
    );

    packets.push(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_vec());

    packets
}

fn dhcp_packet(msg_type: u8) -> Vec<u8> {
    let mut p = vec![
        0x01, // BOOTREQUEST
        0x01, // Ethernet
        0x06, // MAC len
        0x00, // hops
        0x39, 0x03, 0xF3, 0x26, // xid
        0x00, 0x00, 0x80, 0x00, // broadcast
        0x00, 0x00, 0x00, 0x00, // ciaddr
        0x00, 0x00, 0x00, 0x00, // yiaddr
        0x00, 0x00, 0x00, 0x00, // siaddr
        0x00, 0x00, 0x00, 0x00, // giaddr
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, // chaddr
    ];

    p.resize(236, 0);
    p.extend([0x63, 0x82, 0x53, 0x63]); // magic cookie
    p.extend([53, 1, msg_type]); // DHCP message type
    p.push(255); // END

    p
}

fn dhcp_reply(msg_type: u8) -> Vec<u8> {
    let mut p = dhcp_packet(msg_type);
    p[0] = 0x02; // BOOTREPLY
    p
}

fn main() {
    let rule_engine = RuleEngine::new();

    let packets = sample_packets();

    for (i, packet) in packets.iter().enumerate() {
        let prediction = rule_engine.dissect_packet(packet);
        println!("Prediction for packet {i}: {:?}", prediction);
    }
}
