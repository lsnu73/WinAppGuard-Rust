use super::*;

impl CommandRouter {
    pub(super) fn register_feature_handlers(&mut self) -> Result<(), String> {
        let shared = self.shared.clone();
        self.register(
            SET_FEATURE_ENABLED,
            "features",
            Arc::new(move |req| {
                let params: FeatureSwitchRequest = parse_params(req)?;
                crate::feature_control::set_feature_enabled(
                    &shared,
                    &params.feature,
                    params.enabled,
                )
                .map_err(|err| HandlerError::new(ErrorCode::InvalidRequest, err))
                .and_then(to_value)
            }),
        )?;
        Ok(())
    }
}
