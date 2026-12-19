use super::*;

impl HistoryDb {
    pub fn load_traffic_programs(&self) -> Result<Vec<TrafficProgramDto>, HistoryError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT key, path, name, is_path_known, pids, bytes_in, bytes_out, \
             tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
             packets_in, packets_out, last_seen_unix_ms \
             FROM traffic_programs ORDER BY key ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let pids_raw: String = row.get(4)?;
            Ok(TrafficProgramDto {
                key: row.get(0)?,
                path: row.get(1)?,
                name: row.get(2)?,
                is_path_known: row.get::<_, i64>(3)? != 0,
                pids: parse_pids(&pids_raw),
                bytes_in: non_negative_u64(row.get::<_, i64>(5)?),
                bytes_out: non_negative_u64(row.get::<_, i64>(6)?),
                tcp_bytes_in: non_negative_u64(row.get::<_, i64>(7)?),
                tcp_bytes_out: non_negative_u64(row.get::<_, i64>(8)?),
                udp_bytes_in: non_negative_u64(row.get::<_, i64>(9)?),
                udp_bytes_out: non_negative_u64(row.get::<_, i64>(10)?),
                packets_in: non_negative_u64(row.get::<_, i64>(11)?),
                packets_out: non_negative_u64(row.get::<_, i64>(12)?),
                last_seen_unix_ms: row.get(13)?,
            })
        })?;
        let mut programs = Vec::new();
        for row in rows {
            programs.push(row?);
        }
        Ok(programs)
    }

    pub fn save_traffic_programs(
        &self,
        programs: &[TrafficProgramDto],
    ) -> Result<(), HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM traffic_programs", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO traffic_programs(key, path, name, is_path_known, pids, \
                 bytes_in, bytes_out, tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
                 packets_in, packets_out, last_seen_unix_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for program in programs {
                let pids_json = serde_json::to_string(&program.pids)?;
                stmt.execute(rusqlite::params![
                    program.key,
                    program.path,
                    program.name,
                    i64::from(program.is_path_known),
                    pids_json,
                    to_i64(program.bytes_in),
                    to_i64(program.bytes_out),
                    to_i64(program.tcp_bytes_in),
                    to_i64(program.tcp_bytes_out),
                    to_i64(program.udp_bytes_in),
                    to_i64(program.udp_bytes_out),
                    to_i64(program.packets_in),
                    to_i64(program.packets_out),
                    program.last_seen_unix_ms,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_traffic_adapters(&self) -> Result<Vec<TrafficAdapterDto>, HistoryError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT device, name, state, last_error, bytes_in, bytes_out, \
             tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
             tcp_packets, udp_packets, received, dropped \
             FROM traffic_adapters ORDER BY device ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TrafficAdapterDto {
                device: row.get(0)?,
                name: row.get(1)?,
                state: row.get(2)?,
                last_error: row.get(3)?,
                bytes_in: non_negative_u64(row.get::<_, i64>(4)?),
                bytes_out: non_negative_u64(row.get::<_, i64>(5)?),
                tcp_bytes_in: non_negative_u64(row.get::<_, i64>(6)?),
                tcp_bytes_out: non_negative_u64(row.get::<_, i64>(7)?),
                udp_bytes_in: non_negative_u64(row.get::<_, i64>(8)?),
                udp_bytes_out: non_negative_u64(row.get::<_, i64>(9)?),
                tcp_packets: non_negative_u64(row.get::<_, i64>(10)?),
                udp_packets: non_negative_u64(row.get::<_, i64>(11)?),
                received: non_negative_u64(row.get::<_, i64>(12)?),
                dropped: non_negative_u64(row.get::<_, i64>(13)?),
            })
        })?;
        let mut adapters = Vec::new();
        for row in rows {
            adapters.push(row?);
        }
        Ok(adapters)
    }

    pub fn save_traffic_adapters(
        &self,
        adapters: &[TrafficAdapterDto],
    ) -> Result<(), HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM traffic_adapters", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO traffic_adapters(device, name, state, last_error, \
                 bytes_in, bytes_out, tcp_bytes_in, tcp_bytes_out, udp_bytes_in, udp_bytes_out, \
                 tcp_packets, udp_packets, received, dropped) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for adapter in adapters {
                stmt.execute(rusqlite::params![
                    adapter.device,
                    adapter.name,
                    adapter.state,
                    adapter.last_error,
                    to_i64(adapter.bytes_in),
                    to_i64(adapter.bytes_out),
                    to_i64(adapter.tcp_bytes_in),
                    to_i64(adapter.tcp_bytes_out),
                    to_i64(adapter.udp_bytes_in),
                    to_i64(adapter.udp_bytes_out),
                    to_i64(adapter.tcp_packets),
                    to_i64(adapter.udp_packets),
                    to_i64(adapter.received),
                    to_i64(adapter.dropped),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn clear_traffic(&self) -> Result<usize, HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let programs = tx.execute("DELETE FROM traffic_programs", [])?;
        let _ = tx.execute("DELETE FROM traffic_adapters", [])?;
        tx.commit()?;
        Ok(programs)
    }
}
