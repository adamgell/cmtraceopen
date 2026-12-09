pub(super) fn is_canonical_rotation_number(value: u32) -> bool {
    value != 0
}

pub(super) fn parse_canonical_rotation_number(value: &str) -> Option<u32> {
    let first = value.as_bytes().first()?;
    if *first == b'0' || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    value
        .parse::<u32>()
        .ok()
        .filter(|value| is_canonical_rotation_number(*value))
}

/// Timestamped rotations use exactly `YYYYMMDD-HHMMSS`.
pub(super) fn is_canonical_rotation_timestamp(value: &str) -> bool {
    value.len() == "YYYYMMDD-HHMMSS".len()
        && jiff::civil::DateTime::strptime("%Y%m%d-%H%M%S", value)
            .is_ok_and(|timestamp| timestamp.strftime("%Y%m%d-%H%M%S").to_string() == value)
}
