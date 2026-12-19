use super::*;

impl HistoryDb {
    pub fn insert_dns(&self, record: &DnsRecordDto) -> Result<(), HistoryError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO dns_events(time_unix_ms, pid, process_path, process_name, query_name, status, event_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                record.time_unix_ms,
                record.pid as i64,
                record.process_path,
                record.process_name,
                record.query_name,
                record.status,
                record.event_id as i64,
            ],
        )?;
        Ok(())
    }

    pub fn insert_dns_batch(&self, records: &[DnsRecordDto]) -> Result<(), HistoryError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for record in records {
            tx.execute(
                "INSERT INTO dns_events(time_unix_ms, pid, process_path, process_name, query_name, status, event_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    record.time_unix_ms,
                    record.pid as i64,
                    record.process_path,
                    record.process_name,
                    record.query_name,
                    record.status,
                    record.event_id as i64,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn query_dns(
        &self,
        request: &DnsQueryRequest,
    ) -> Result<(Vec<DnsRecordDto>, usize), HistoryError> {
        let limit = request.limit.unwrap_or(200).clamp(1, 1000) as usize;
        let offset = request.offset.unwrap_or(0) as usize;
        let mut clauses: Vec<&str> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(search) = request.search.as_deref().map(str::trim) {
            if !search.is_empty() {
                let pattern = format!("%{}%", search.to_ascii_lowercase());
                clauses.push(
                    "(lower(query_name) LIKE ? OR lower(process_path) LIKE ? \
                     OR lower(process_name) LIKE ? OR lower(status) LIKE ?)",
                );
                for _ in 0..4 {
                    values.push(Value::Text(pattern.clone()));
                }
            }
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let conn = self.lock();
        let total: usize = conn.query_row(
            &format!("SELECT COUNT(*) FROM dns_events{where_sql}"),
            params_from_iter(values.iter()),
            |row| row.get::<_, i64>(0),
        )? as usize;

        let mut page_values = values;
        page_values.push(Value::Integer(limit as i64));
        page_values.push(Value::Integer(offset as i64));
        let sql = format!(
            "SELECT time_unix_ms, pid, process_path, process_name, query_name, status, event_id \
             FROM dns_events{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(page_values.iter()), |row| {
            Ok(DnsRecordDto {
                time_unix_ms: row.get(0)?,
                pid: row.get::<_, i64>(1)? as u32,
                process_path: row.get(2)?,
                process_name: row.get(3)?,
                query_name: row.get(4)?,
                status: row.get(5)?,
                event_id: row.get::<_, i64>(6)? as u32,
            })
        })?;
        let mut records = Vec::new();
        for record in rows {
            records.push(record?);
        }
        Ok((records, total))
    }

    pub fn clear_dns(&self) -> Result<usize, HistoryError> {
        let conn = self.lock();
        let deleted = conn.execute("DELETE FROM dns_events", [])?;
        Ok(deleted)
    }

    pub fn prune_dns(
        &self,
        retention_days: i64,
        now_unix_ms: i64,
        row_limit: usize,
    ) -> Result<usize, HistoryError> {
        prune_table(
            &self.lock(),
            "dns_events",
            retention_days,
            now_unix_ms,
            row_limit,
        )
    }
}
