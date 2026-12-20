//! 离线详细地图数据：Natural Earth 1:10m 一级行政区边界（简化）与主要城市点位。
//! 二进制资源在编译期内嵌，首次绘制地图时惰性解析。

use std::sync::OnceLock;

pub const MAP_DETAIL_MAGIC: &[u8; 8] = b"WAGMD001";
const MAP_DETAIL_BYTES: &[u8] = include_bytes!("../../assets/map_detail.bin");

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DetailBounds {
    pub min_lon: f64,
    pub max_lon: f64,
    pub min_lat: f64,
    pub max_lat: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DetailRing {
    pub bounds: DetailBounds,
    pub points: Vec<(i16, i16)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DetailCity {
    pub lon: f64,
    pub lat: f64,
    pub rank: u8,
    pub capital: bool,
    pub world_city: bool,
    pub name_en: String,
    pub name_zh: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DetailMapData {
    pub rings: Vec<DetailRing>,
    pub cities: Vec<DetailCity>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn i16(&mut self) -> Option<i16> {
        let bytes = self.take(2)?;
        Some(i16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn cstr(&mut self) -> Option<String> {
        let rest = self.bytes.get(self.pos..)?;
        let len = rest.iter().position(|&byte| byte == 0)?;
        let text = std::str::from_utf8(&rest[..len]).ok()?.to_string();
        self.pos += len + 1;
        Some(text)
    }
}

fn parse_coord(lon: i16, lat: i16) -> (f64, f64) {
    (lon as f64 / 100.0, lat as f64 / 100.0)
}

fn parse_ring(reader: &mut Reader<'_>) -> Result<DetailRing, String> {
    let count = reader.u32().ok_or("地图数据截断")? as usize;
    if count < 3 || count > 1_000_000 {
        return Err("地图边界点数非法".to_string());
    }
    let mut points = Vec::with_capacity(count);
    let mut min_lon = f64::INFINITY;
    let mut max_lon = f64::NEG_INFINITY;
    let mut min_lat = f64::INFINITY;
    let mut max_lat = f64::NEG_INFINITY;
    for _ in 0..count {
        let lon = reader.i16().ok_or("地图数据截断")?;
        let lat = reader.i16().ok_or("地图数据截断")?;
        if !(-18000..=18000).contains(&lon) || !(-9000..=9000).contains(&lat) {
            return Err("地图坐标超出范围".to_string());
        }
        let (lon_f, lat_f) = parse_coord(lon, lat);
        min_lon = min_lon.min(lon_f);
        max_lon = max_lon.max(lon_f);
        min_lat = min_lat.min(lat_f);
        max_lat = max_lat.max(lat_f);
        points.push((lon, lat));
    }
    Ok(DetailRing {
        bounds: DetailBounds {
            min_lon,
            max_lon,
            min_lat,
            max_lat,
        },
        points,
    })
}

fn parse_city(reader: &mut Reader<'_>) -> Result<DetailCity, String> {
    let lon = reader.i16().ok_or("地图数据截断")?;
    let lat = reader.i16().ok_or("地图数据截断")?;
    if !(-18000..=18000).contains(&lon) || !(-9000..=9000).contains(&lat) {
        return Err("城市坐标超出范围".to_string());
    }
    let rank = reader.u8().ok_or("地图数据截断")?;
    let flags = reader.u8().ok_or("地图数据截断")?;
    let name_en = reader.cstr().ok_or("城市名称损坏")?;
    let mut name_zh = reader.cstr().ok_or("城市名称损坏")?;
    if name_zh.trim().is_empty() {
        name_zh = name_en.clone();
    }
    let (lon, lat) = parse_coord(lon, lat);
    Ok(DetailCity {
        lon,
        lat,
        rank,
        capital: flags & 1 != 0,
        world_city: flags & 2 != 0,
        name_en,
        name_zh,
    })
}

/// 解析详细地图二进制数据；任一字段损坏时返回错误，不 panic。
pub fn parse_detail_map(bytes: &[u8]) -> Result<DetailMapData, String> {
    let mut reader = Reader::new(bytes);
    let magic = reader.take(8).ok_or("地图数据过短")?;
    if magic != MAP_DETAIL_MAGIC {
        return Err("地图数据标识错误".to_string());
    }
    let ring_count = reader.u32().ok_or("地图数据截断")? as usize;
    if ring_count > 100_000 {
        return Err("地图边界数量非法".to_string());
    }
    let mut rings = Vec::with_capacity(ring_count);
    for _ in 0..ring_count {
        rings.push(parse_ring(&mut reader)?);
    }
    let city_count = reader.u32().ok_or("地图数据截断")? as usize;
    if city_count > 100_000 {
        return Err("城市数量非法".to_string());
    }
    let mut cities = Vec::with_capacity(city_count);
    for _ in 0..city_count {
        cities.push(parse_city(&mut reader)?);
    }
    // 按等级排序，保证标签避让时重要城市优先落位。
    cities.sort_by(|left, right| {
        left.rank
            .cmp(&right.rank)
            .then_with(|| right.capital.cmp(&left.capital))
            .then_with(|| left.name_en.cmp(&right.name_en))
    });
    Ok(DetailMapData { rings, cities })
}

/// 惰性解析内嵌的详细地图数据；解析失败时退化为空数据，不影响国家级别地图。
pub fn detail_map() -> &'static DetailMapData {
    static DATA: OnceLock<DetailMapData> = OnceLock::new();
    DATA.get_or_init(|| {
        parse_detail_map(MAP_DETAIL_BYTES).unwrap_or_else(|_| DetailMapData::default())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bytes() -> Vec<u8> {
        let mut bytes = MAP_DETAIL_MAGIC.to_vec();
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&3u32.to_le_bytes());
        for (lon, lat) in [(10380i16, 120i16), (10450i16, 120i16), (10400i16, 180i16)] {
            bytes.extend_from_slice(&lon.to_le_bytes());
            bytes.extend_from_slice(&lat.to_le_bytes());
        }
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&10385i16.to_le_bytes());
        bytes.extend_from_slice(&129i16.to_le_bytes());
        bytes.push(1);
        bytes.push(3);
        bytes.extend_from_slice(b"Singapore\0");
        bytes.extend_from_slice("新加坡".as_bytes());
        bytes.push(0);
        bytes
    }

    #[test]
    fn parses_ring_bounds_and_city_fields() {
        let data = parse_detail_map(&sample_bytes()).expect("valid sample");
        assert_eq!(data.rings.len(), 1);
        let ring = &data.rings[0];
        assert_eq!(ring.points.len(), 3);
        assert_eq!(ring.bounds.min_lon, 103.8);
        assert_eq!(ring.bounds.max_lon, 104.5);
        assert_eq!(ring.bounds.min_lat, 1.2);
        assert_eq!(ring.bounds.max_lat, 1.8);
        assert_eq!(data.cities.len(), 1);
        let city = &data.cities[0];
        assert_eq!(city.name_en, "Singapore");
        assert_eq!(city.name_zh, "新加坡");
        assert_eq!(city.rank, 1);
        assert!(city.capital);
        assert!(city.world_city);
        assert_eq!(city.lon, 103.85);
        assert_eq!(city.lat, 1.29);
    }

    #[test]
    fn rejects_malformed_detail_data() {
        assert!(parse_detail_map(&[]).is_err());
        assert!(parse_detail_map(b"BADMAGIC").is_err());
        let mut truncated = sample_bytes();
        truncated.truncate(truncated.len() - 3);
        assert!(parse_detail_map(&truncated).is_err());

        let mut bad_ring_count = MAP_DETAIL_MAGIC.to_vec();
        bad_ring_count.extend_from_slice(&1u32.to_le_bytes());
        bad_ring_count.extend_from_slice(&2u32.to_le_bytes());
        assert!(parse_detail_map(&bad_ring_count).is_err());

        let mut bad_utf8 = sample_bytes();
        let pos = bad_utf8.len() - 8;
        bad_utf8[pos] = 0xFF;
        assert!(parse_detail_map(&bad_utf8).is_err());
    }

    #[test]
    fn embedded_detail_data_is_valid_and_has_expected_coverage() {
        let data = detail_map();
        assert!(data.rings.len() > 5_000, "应包含一级行政区边界");
        assert!(data.cities.len() > 7_000, "应包含主要城市点位");
        let all_points: usize = data.rings.iter().map(|ring| ring.points.len()).sum();
        assert!(all_points > 100_000);
        for ring in &data.rings {
            assert!(ring.points.len() >= 3);
            assert!(ring.bounds.min_lon >= -180.0 && ring.bounds.max_lon <= 180.0);
            assert!(ring.bounds.min_lat >= -90.0 && ring.bounds.max_lat <= 90.0);
        }
        let singapore = data
            .cities
            .iter()
            .find(|city| city.name_en == "Singapore")
            .expect("应包含新加坡城市点");
        assert_eq!(singapore.name_zh, "新加坡");
        assert!(singapore.capital);
    }
}
