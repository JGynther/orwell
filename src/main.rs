use orwell::primitives::{Packet, Protocol};
use pcap::{Capture, Device};

fn main() {
    let device = Device::list()
        .expect("Failed to list devices")
        .into_iter()
        .find(|d| d.name == "en0")
        .expect("No interface 'en0'");

    let mut capture = Capture::from_device(device)
        .expect("Failed to create capture handle")
        .immediate_mode(true)
        .open()
        .expect("Failed to activate capture");

    while let Ok(packet) = capture.next_packet() {
        if let Some(parsed) = Packet::parse(packet.data) {
            println!("{parsed}")
        }
    }
}
