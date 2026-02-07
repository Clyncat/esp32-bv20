use esp_idf_svc::hal::delay::FreeRtos;
use esp_idf_svc::hal::gpio::AnyIOPin;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::hal::prelude::*;
use esp_idf_svc::hal::uart::*;

// SSP Protocol Constants
const STX: u8 = 0x7F;
const CMD_SYNC: u8 = 0x11;
const CMD_POLL: u8 = 0x07;
const CMD_ENABLE: u8 = 0x0A;
const CMD_SET_INHIBITS: u8 = 0x02;
const _CMD_DISABLE: u8 = 0x09;
const CMD_ACCEPT: u8 = 0x40;
const _CMD_REJECT: u8 = 0x41;
const _CMD_GET_STATUS: u8 = 0x37;

// Response Codes
const RESP_OK: u8 = 0xF0;
const RESP_NOTE_ESCROW: u8 = 0xEF;
const RESP_NOTE_STACKED: u8 = 0xEE;
const RESP_NOTE_REJECTED: u8 = 0xED;
const RESP_NOTE_JAMMED: u8 = 0xEC;
const RESP_DISABLED: u8 = 0xEA;
const RESP_FRAUD_ATTEMPT: u8 = 0xE8;
const RESP_STACKER_FULL: u8 = 0xE6;

fn calculate_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    let poly: u16 = 0x8005;

    for byte in data {
        crc ^= (*byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ poly;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

struct SSPPacket {
    sequence: u8,
    command: u8,
    data: Vec<u8>,
}

impl SSPPacket {
    fn new(sequence: u8, command: u8) -> Self {
        Self {
            sequence,
            command,
            data: Vec::new(),
        }
    }

    fn with_data(sequence: u8, command: u8, data: Vec<u8>) -> Self {
        Self {
            sequence,
            command,
            data,
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut packet = vec![
            STX,
            self.sequence,
            (1 + self.data.len()) as u8,
            self.command,
        ];

        packet.extend_from_slice(&self.data);

        let crc = calculate_crc16(&packet[1..]);
        packet.push((crc & 0xFF) as u8);
        packet.push(((crc >> 8) & 0xFF) as u8);

        packet
    }
}

fn parse_response(data: &[u8]) -> Option<(u8, Vec<u8>)> {
    if data.len() < 5 || data[0] != STX {
        return None;
    }

    let sequence = data[1];
    let length = data[2] as usize;

    if data.len() < 3 + length + 2 {
        return None;
    }

    let recv_crc = (data[3 + length] as u16) | ((data[3 + length + 1] as u16) << 8);
    let calc_crc = calculate_crc16(&data[1..3 + length]);

    if recv_crc != calc_crc {
        log::warn!(
            "CRC mismatch! Expected: {:04X}, Got: {:04X}",
            calc_crc,
            recv_crc
        );
        return None;
    }

    let response_data = if length > 0 {
        data[3..3 + length].to_vec()
    } else {
        Vec::new()
    };

    Some((sequence, response_data))
}

enum BV20State {
    Syncing,
    Enabling,
    SettingInhibits,
    Polling,
}

fn main() {
    esp_idf_svc::sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    log::info!("========================================");
    log::info!("  BV20 Bill Acceptor - SSP Protocol");
    log::info!("========================================");

    let peripherals = Peripherals::take().unwrap();

    let tx = peripherals.pins.gpio18;
    let rx = peripherals.pins.gpio17;

    log::info!("Configuring UART1:");
    log::info!("  TX: GPIO18 -> BV20 Pin 5 (RX)");
    log::info!("  RX: GPIO17 -> BV20 Pin 1 (TX)");
    log::info!("  Baud: 9600");

    let config = config::Config::new()
        .baudrate(Hertz(9600))
        .data_bits(config::DataBits::DataBits8)
        .parity_none()
        .stop_bits(config::StopBits::STOP1);

    let uart = UartDriver::new(
        peripherals.uart1,
        tx,
        rx,
        Option::<AnyIOPin>::None,
        Option::<AnyIOPin>::None,
        &config,
    )
    .expect("Failed to initialize UART");

    log::info!("✅ UART initialized successfully");
    log::info!("========================================");

    let mut sequence: u8 = 0x80;
    let mut state = BV20State::Syncing;
    let mut total_credits: u32 = 0;
    let mut note_count: u32 = 0;

    loop {
        match state {
            BV20State::Syncing => {
                log::info!("🔄 Sending SYNC command...");

                let packet = SSPPacket::new(sequence, CMD_SYNC);
                let bytes = packet.to_bytes();

                log::debug!("TX: {:02X?}", bytes);

                if let Err(e) = uart.write(&bytes) {
                    log::error!("UART write error: {:?}", e);
                    FreeRtos::delay_ms(1000);
                    continue;
                }

                FreeRtos::delay_ms(100);

                let mut buf = [0u8; 64];
                match uart.read(&mut buf, 500) {
                    Ok(len) if len > 0 => {
                        log::debug!("RX: {:02X?}", &buf[..len]);

                        if let Some((seq, data)) = parse_response(&buf[..len]) {
                            if !data.is_empty() && data[0] == RESP_OK {
                                log::info!("✅ SYNC successful! (Seq: 0x{:02X})", seq);
                                state = BV20State::Enabling;
                            } else {
                                log::warn!("Unexpected response: {:02X?}", data);
                            }
                        }
                    }
                    Ok(_) => {
                        log::warn!("No response to SYNC");
                    }
                    Err(e) => {
                        log::error!("UART read error: {:?}", e);
                    }
                }

                sequence ^= 0x80;
                FreeRtos::delay_ms(500);
            }

            BV20State::Enabling => {
                log::info!("🔓 Sending ENABLE command...");

                let packet = SSPPacket::new(sequence, CMD_ENABLE);
                let bytes = packet.to_bytes();

                log::debug!("TX: {:02X?}", bytes);

                if let Err(e) = uart.write(&bytes) {
                    log::error!("UART write error: {:?}", e);
                    FreeRtos::delay_ms(1000);
                    continue;
                }

                FreeRtos::delay_ms(100);

                let mut buf = [0u8; 64];
                match uart.read(&mut buf, 500) {
                    Ok(len) if len > 0 => {
                        log::debug!("RX: {:02X?}", &buf[..len]);

                        if let Some((_seq, data)) = parse_response(&buf[..len]) {
                            if !data.is_empty() && data[0] == RESP_OK {
                                log::info!("✅ BV20 ENABLED!");
                                state = BV20State::SettingInhibits;
                            }
                        }
                    }
                    Ok(_) => {
                        log::warn!("No response to ENABLE");
                    }
                    Err(e) => {
                        log::error!("UART read error: {:?}", e);
                    }
                }

                sequence ^= 0x80;
                FreeRtos::delay_ms(500);
            }

            BV20State::SettingInhibits => {
                log::info!("🔧 Setting inhibits (enabling all channels)...");

                let inhibit_data = vec![0xFF, 0xFF];

                let packet = SSPPacket::with_data(sequence, CMD_SET_INHIBITS, inhibit_data);
                let bytes = packet.to_bytes();

                log::info!("TX: {:02X?}", bytes);

                if let Err(e) = uart.write(&bytes) {
                    log::error!("UART write error: {:?}", e);
                    FreeRtos::delay_ms(1000);
                    continue;
                }

                FreeRtos::delay_ms(100);

                let mut buf = [0u8; 64];
                match uart.read(&mut buf, 500) {
                    Ok(len) if len > 0 => {
                        log::info!("RX: {:02X?}", &buf[..len]);

                        if let Some((_seq, data)) = parse_response(&buf[..len]) {
                            if !data.is_empty() && data[0] == RESP_OK {
                                log::info!("✅ Inhibits set successfully!");
                                log::info!("========================================");
                                log::info!("💡 BV20 LED should now be GREEN/ON");
                                log::info!("💵 Ready to accept bank notes!");
                                log::info!("📊 Monitoring events...");
                                log::info!("========================================");
                                state = BV20State::Polling;
                            } else {
                                log::warn!("Unexpected response: {:02X?}", data);
                            }
                        }
                    }
                    Ok(_) => {
                        log::warn!("No response to SET_INHIBITS");
                    }
                    Err(e) => {
                        log::error!("UART read error: {:?}", e);
                    }
                }

                sequence ^= 0x80;
                FreeRtos::delay_ms(500);
            }

            BV20State::Polling => {
                static mut POLL_COUNT: u32 = 0;

                let packet = SSPPacket::new(sequence, CMD_POLL);
                let bytes = packet.to_bytes();

                if let Err(e) = uart.write(&bytes) {
                    log::error!("UART write error: {:?}", e);
                    FreeRtos::delay_ms(200);
                    continue;
                }

                FreeRtos::delay_ms(50);

                let mut buf = [0u8; 64];
                let mut total_read = 0;

                for attempt in 0..5 {
                    match uart.read(&mut buf[total_read..], 100) {
                        Ok(len) if len > 0 => {
                            total_read += len;
                            if total_read >= 5 {
                                break;
                            }
                        }
                        _ => {}
                    }

                    if attempt < 4 && total_read < 5 {
                        FreeRtos::delay_ms(20);
                    }
                }

                if total_read > 0 {
                    if let Some((_seq, data)) = parse_response(&buf[..total_read]) {
                        if !data.is_empty() {
                            // ตรวจสอบทุก byte ใน response
                            let mut has_event = false;
                            let mut i = 0;

                            while i < data.len() {
                                match data[i] {
                                    RESP_OK => {
                                        // Idle - no action
                                    }

                                    RESP_NOTE_ESCROW => {
                                        has_event = true;
                                        let note_value =
                                            if i + 1 < data.len() { data[i + 1] } else { 0 };

                                        log::info!("========================================");
                                        log::info!("💵 💵 💵 NOTE DETECTED! 💵 💵 💵");
                                        log::info!(
                                            "   Channel: {} (0x{:02X})",
                                            note_value,
                                            note_value
                                        );
                                        log::info!("   Raw data: {:02X?}", data);
                                        log::info!("========================================");

                                        FreeRtos::delay_ms(200);
                                        sequence ^= 0x80;

                                        let accept_packet = SSPPacket::new(sequence, CMD_ACCEPT);
                                        let accept_bytes = accept_packet.to_bytes();

                                        log::info!("✅ Sending ACCEPT: {:02X?}", accept_bytes);
                                        uart.write(&accept_bytes).ok();
                                        FreeRtos::delay_ms(20);

                                        i += 1; // Skip note value byte
                                    }

                                    RESP_NOTE_STACKED => {
                                        has_event = true;
                                        let note_value =
                                            if i + 1 < data.len() { data[i + 1] } else { 0 };
                                        note_count += 1;

                                        // แปลง channel เป็นมูลค่าจริง
                                        let actual_value = match note_value {
                                            0 => 20,
                                            1 => 50,
                                            2 => 100,
                                            3 => 100,
                                            4 => 500,
                                            5 => 1000,
                                            _ => note_value as u32,
                                        };

                                        total_credits += actual_value;

                                        log::info!("========================================");
                                        log::info!("🎉 🎉 🎉 NOTE STACKED! 🎉 🎉 🎉");
                                        log::info!("   Channel: {}", note_value);
                                        log::info!("   Value: {} baht", actual_value);
                                        log::info!("   Count: {}", note_count);
                                        log::info!("💰 TOTAL: {} baht", total_credits);
                                        log::info!("========================================");

                                        i += 1; // Skip note value byte
                                    }

                                    RESP_NOTE_REJECTED => {
                                        has_event = true;
                                        log::warn!("========================================");
                                        log::warn!("❌ ❌ ❌ NOTE REJECTED! ❌ ❌ ❌");
                                        log::warn!("   This note is not recognized");
                                        log::warn!("   Raw data: {:02X?}", data);
                                        log::warn!("========================================");
                                    }

                                    RESP_NOTE_JAMMED => {
                                        has_event = true;
                                        log::error!("========================================");
                                        log::error!("⚠️  ⚠️  ⚠️  JAMMED! ⚠️  ⚠️  ⚠️");
                                        log::error!("   Check device!");
                                        log::error!("========================================");
                                    }

                                    RESP_DISABLED => {
                                        has_event = true;
                                        log::warn!("DISABLED - re-enabling...");
                                        state = BV20State::Enabling;
                                    }

                                    RESP_FRAUD_ATTEMPT => {
                                        has_event = true;
                                        log::error!("⚠️  FRAUD ATTEMPT!");
                                    }

                                    RESP_STACKER_FULL => {
                                        has_event = true;
                                        log::error!("⚠️  STACKER FULL!");
                                    }

                                    _ => {
                                        // Unknown or data byte, skip
                                    }
                                }

                                i += 1;
                            }

                            if !has_event {
                                unsafe {
                                    POLL_COUNT += 1;
                                    if POLL_COUNT % 50 == 0 {
                                        log::info!("⏳ Polling... ({} polls, idle)", POLL_COUNT);
                                    }
                                }
                            }
                        }
                    }
                }

                sequence ^= 0x80;
                FreeRtos::delay_ms(200);
            }
        }
    }
}
