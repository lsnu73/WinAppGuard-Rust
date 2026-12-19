use super::*;

impl HistoryDb {
    pub fn upsert_incident(&self, incident: &IncidentDto) -> Result<(), HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO incidents(id, story, title, status, confidence, root_pid, root_start_unix_ms, \
             first_unix_ms, last_unix_ms, truncated, dismiss_reason, updated_unix_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT(id) DO UPDATE SET story = excluded.story, title = excluded.title, \
             status = excluded.status, confidence = excluded.confidence, root_pid = excluded.root_pid, \
             root_start_unix_ms = excluded.root_start_unix_ms, first_unix_ms = excluded.first_unix_ms, \
             last_unix_ms = excluded.last_unix_ms, truncated = excluded.truncated, \
             dismiss_reason = excluded.dismiss_reason, updated_unix_ms = excluded.updated_unix_ms",
            rusqlite::params![
                incident.id,
                incident.story,
                incident.title,
                incident.status,
                incident.confidence,
                i64::from(incident.root_pid),
                incident.root_start_unix_ms,
                incident.first_unix_ms,
                incident.last_unix_ms,
                i64::from(incident.truncated),
                incident.dismiss_reason,
                now_unix_ms(),
            ],
        )?;
        tx.execute(
            "DELETE FROM incident_nodes WHERE incident_id = ?1",
            [incident.id],
        )?;
        tx.execute(
            "DELETE FROM incident_edges WHERE incident_id = ?1",
            [incident.id],
        )?;

        let mut node_ids: HashMap<i64, i64> = HashMap::new();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO incident_nodes(incident_id, node_index, kind, observed_unix_ms, \
                 source_time_unix_ms, source, exe_path, pid, process_start_unix_ms, parent_pid, \
                 parent_start_unix_ms, attribution_exact, lolbin_rule, remote, remote_port, protocol, \
                 domain, signature_id, category, confidence, block_ref, verdict, uncertain) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
                 ?18, ?19, ?20, ?21, ?22, ?23)",
            )?;
            for (index, node) in incident.nodes.iter().enumerate() {
                stmt.execute(rusqlite::params![
                    incident.id,
                    index as i64,
                    node.kind,
                    node.observed_unix_ms,
                    node.source_time_unix_ms,
                    node.source,
                    node.exe_path,
                    i64::from(node.pid),
                    node.process_start_unix_ms,
                    i64::from(node.parent_pid),
                    node.parent_start_unix_ms,
                    i64::from(node.attribution_exact),
                    node.lolbin_rule,
                    node.remote,
                    i64::from(node.remote_port),
                    node.protocol,
                    node.domain,
                    node.signature_id,
                    node.category,
                    node.confidence,
                    node.block_ref,
                    node.verdict,
                    i64::from(node.uncertain),
                ])?;
                let row_id = tx.last_insert_rowid();
                node_ids.insert(node.id, row_id);
            }
        }

        {
            let mut stmt = tx.prepare(
                "INSERT INTO incident_edges(incident_id, from_node_id, to_node_id, relation, \
                 evidence_text, weight, uncertain, edge_time_unix_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for edge in &incident.edges {
                let from_node_id = node_ids
                    .get(&edge.from_node_id)
                    .copied()
                    .unwrap_or(edge.from_node_id);
                let to_node_id = node_ids
                    .get(&edge.to_node_id)
                    .copied()
                    .unwrap_or(edge.to_node_id);
                stmt.execute(rusqlite::params![
                    incident.id,
                    from_node_id,
                    to_node_id,
                    edge.relation,
                    edge.evidence_text,
                    edge.weight,
                    i64::from(edge.uncertain),
                    edge.edge_time_unix_ms,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_incident(&self, id: i64) -> Result<Option<IncidentDto>, HistoryError> {
        let conn = self.lock();
        let mut incident = conn
            .query_row(
                "SELECT id, story, title, status, confidence, root_pid, root_start_unix_ms, \
                 first_unix_ms, last_unix_ms, truncated, dismiss_reason \
                 FROM incidents WHERE id = ?1",
                [id],
                read_incident_row,
            )
            .optional()?;
        let Some(incident) = incident.as_mut() else {
            return Ok(None);
        };

        {
            let mut stmt = conn.prepare(
                "SELECT id, kind, observed_unix_ms, source_time_unix_ms, source, exe_path, pid, \
                 process_start_unix_ms, parent_pid, parent_start_unix_ms, attribution_exact, \
                 lolbin_rule, remote, remote_port, protocol, domain, signature_id, category, \
                 confidence, block_ref, verdict, uncertain \
                 FROM incident_nodes WHERE incident_id = ?1 ORDER BY node_index ASC, id ASC",
            )?;
            let rows = stmt.query_map([id], read_node_row)?;
            for row in rows {
                incident.nodes.push(row?);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT from_node_id, to_node_id, relation, evidence_text, weight, uncertain, \
                 edge_time_unix_ms FROM incident_edges WHERE incident_id = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([id], read_edge_row)?;
            for row in rows {
                incident.edges.push(row?);
            }
        }
        Ok(Some(incident.clone()))
    }

    pub fn query_incidents(
        &self,
        status: Option<&str>,
        story: Option<&str>,
        min_confidence: Option<i32>,
        limit: usize,
    ) -> Result<Vec<IncidentDto>, HistoryError> {
        let limit = limit.clamp(1, 500) as i64;
        let mut clauses: Vec<&str> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(status) = status
            .map(str::trim)
            .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("all"))
        {
            clauses.push("status = ?");
            values.push(Value::Text(status.to_string()));
        }
        if let Some(story) = story
            .map(str::trim)
            .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("all"))
        {
            clauses.push("story = ?");
            values.push(Value::Text(story.to_string()));
        }
        if let Some(min_confidence) = min_confidence {
            clauses.push("confidence >= ?");
            values.push(Value::Integer(i64::from(min_confidence)));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        values.push(Value::Integer(limit));
        let sql = format!(
            "SELECT id, story, title, status, confidence, root_pid, root_start_unix_ms, \
             first_unix_ms, last_unix_ms, truncated, dismiss_reason FROM incidents{where_sql} \
             ORDER BY last_unix_ms DESC, id DESC LIMIT ?"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), read_incident_row)?;
        let mut incidents = Vec::new();
        for row in rows {
            incidents.push(row?);
        }
        Ok(incidents)
    }

    pub fn clear_incidents(&self) -> Result<usize, HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM incident_edges", [])?;
        tx.execute("DELETE FROM incident_nodes", [])?;
        let deleted = tx.execute("DELETE FROM incidents", [])?;
        tx.commit()?;
        Ok(deleted)
    }

    pub fn prune_incidents(
        &self,
        retention_days: u32,
        max_rows: usize,
    ) -> Result<usize, HistoryError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut deleted = 0usize;

        if retention_days > 0 {
            let cutoff =
                now_unix_ms().saturating_sub(i64::from(retention_days).saturating_mul(86_400_000));
            tx.execute(
                "DELETE FROM incident_edges WHERE incident_id IN \
                 (SELECT id FROM incidents WHERE last_unix_ms < ?1)",
                [cutoff],
            )?;
            tx.execute(
                "DELETE FROM incident_nodes WHERE incident_id IN \
                 (SELECT id FROM incidents WHERE last_unix_ms < ?1)",
                [cutoff],
            )?;
            deleted += tx.execute("DELETE FROM incidents WHERE last_unix_ms < ?1", [cutoff])?;
        }

        if max_rows > 0 {
            let max_rows = max_rows as i64;
            tx.execute(
                "DELETE FROM incident_edges WHERE incident_id NOT IN \
                 (SELECT id FROM incidents ORDER BY last_unix_ms DESC, id DESC LIMIT ?1)",
                [max_rows],
            )?;
            tx.execute(
                "DELETE FROM incident_nodes WHERE incident_id NOT IN \
                 (SELECT id FROM incidents ORDER BY last_unix_ms DESC, id DESC LIMIT ?1)",
                [max_rows],
            )?;
            deleted += tx.execute(
                "DELETE FROM incidents WHERE id NOT IN \
                 (SELECT id FROM incidents ORDER BY last_unix_ms DESC, id DESC LIMIT ?1)",
                [max_rows],
            )?;
        }

        tx.commit()?;
        Ok(deleted)
    }

    pub fn incident_count(&self) -> Result<usize, HistoryError> {
        let conn = self.lock();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM incidents", [], |row| row.get(0))?;
        Ok(count.max(0) as usize)
    }
}

pub(crate) fn read_incident_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentDto> {
    Ok(IncidentDto {
        id: row.get(0)?,
        story: row.get(1)?,
        title: row.get(2)?,
        status: row.get(3)?,
        confidence: row.get(4)?,
        root_pid: row.get::<_, i64>(5)? as u32,
        root_start_unix_ms: row.get(6)?,
        first_unix_ms: row.get(7)?,
        last_unix_ms: row.get(8)?,
        truncated: row.get::<_, i64>(9)? != 0,
        dismiss_reason: row.get(10)?,
        nodes: Vec::new(),
        edges: Vec::new(),
    })
}

pub(crate) fn read_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentNodeDto> {
    Ok(IncidentNodeDto {
        id: row.get(0)?,
        kind: row.get(1)?,
        observed_unix_ms: row.get(2)?,
        source_time_unix_ms: row.get(3)?,
        source: row.get(4)?,
        exe_path: row.get(5)?,
        pid: row.get::<_, i64>(6)? as u32,
        process_start_unix_ms: row.get(7)?,
        parent_pid: row.get::<_, i64>(8)? as u32,
        parent_start_unix_ms: row.get(9)?,
        attribution_exact: row.get::<_, i64>(10)? != 0,
        lolbin_rule: row.get(11)?,
        remote: row.get(12)?,
        remote_port: row.get::<_, i64>(13)? as u32,
        protocol: row.get(14)?,
        domain: row.get(15)?,
        signature_id: row.get(16)?,
        category: row.get(17)?,
        confidence: row.get(18)?,
        block_ref: row.get(19)?,
        verdict: row.get(20)?,
        uncertain: row.get::<_, i64>(21)? != 0,
    })
}

pub(crate) fn read_edge_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentEdgeDto> {
    Ok(IncidentEdgeDto {
        from_node_id: row.get(0)?,
        to_node_id: row.get(1)?,
        relation: row.get(2)?,
        evidence_text: row.get(3)?,
        weight: row.get(4)?,
        uncertain: row.get::<_, i64>(5)? != 0,
        edge_time_unix_ms: row.get(6)?,
    })
}
