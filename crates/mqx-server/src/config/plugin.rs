use super::{
    Arc, BTreeSet, DynamicSecurityConfig, ListenerConfig, ParseError, ParseResult, Parser, Path,
    PathBuf, ServerConfig, ServerError, Value, empty, member, required, unsupported,
};
#[cfg(feature = "external-auth")]
use super::{ExternalPluginConfig, ListenerProtocol};

/// Startup-only file callbacks declared through the plugin directives.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FilePlugins {
    password_file: Option<PathBuf>,
    acl_file: Option<PathBuf>,
    // With no file the ACL plugin ignores read/write, but still allows sub/unsub.
    acl_declared: bool,
}

impl FilePlugins {
    pub fn paths(&self) -> (Option<&Path>, Option<&Path>) {
        (self.password_file.as_deref(), self.acl_file.as_deref())
    }

    fn is_declared(&self) -> bool {
        self.password_file.is_some() || self.acl_declared
    }
}

impl ServerConfig {
    /// Returns the effective credential files after validating callback composition.
    pub fn credential_paths_for<'a>(
        &'a self,
        listener: &'a ListenerConfig,
    ) -> (Option<&'a Path>, Option<&'a Path>) {
        let (local_password, local_acl) = listener.security.file_plugins.paths();
        let (global_password, global_acl) = self.security.file_plugins.paths();
        let builtin = self.security_for(listener);
        (
            local_password
                .or(global_password)
                .or(builtin.password_file.as_deref()),
            local_acl.or(global_acl).or(builtin.acl_file.as_deref()),
        )
    }

    /// Keeps the initialized plugins after matching the freshly parsed listeners to
    /// the bound listeners in startup order.
    pub fn retain_startup_plugins(&mut self, bound: &Self) -> Result<(), ServerError> {
        self.security.file_plugins = bound.security.file_plugins.clone();
        self.sparkplug_aware = bound.sparkplug_aware;
        self.plugin_inventory.clone_from(&bound.plugin_inventory);
        #[cfg(feature = "external-auth")]
        self.external_plugins.clone_from(&bound.external_plugins);
        self.dynamic_security = bound.dynamic_security.clone();
        for (fresh, bound) in self.listeners.iter_mut().zip(&bound.listeners) {
            fresh.security.file_plugins = bound.security.file_plugins.clone();
            fresh.dynamic_security = bound.dynamic_security.clone();
            fresh.external_plugin = bound.external_plugin;
            fresh.sparkplug_aware = bound.sparkplug_aware;
        }
        self.validate_plugins()
    }

    fn validate_plugins(&self) -> Result<(), ServerError> {
        let global = &self.security.file_plugins;
        for listener in &self.listeners {
            let local = &listener.security.file_plugins;
            if (local.is_declared() || global.is_declared()) && listener.dynamic_security.is_some()
            {
                return Err(ServerError::Arguments(format!(
                    "Cannot combine a file plugin with Dynamic Security on listener {}: their auth or ACL callbacks overlap.",
                    listener.port,
                )));
            }
            // plugin_init.c: mosquitto_security_init registers plugin callbacks in
            // declaration order. Only an external plugin followed by the built-in
            // password_file/acl_file callbacks has a fixed, replicable order here.
            if listener.external_plugin.is_some()
                && (local.is_declared()
                    || global.is_declared()
                    || listener.dynamic_security.is_some())
            {
                return Err(ServerError::Arguments(format!(
                    "Cannot combine an auth plugin with Dynamic Security or a file plugin on listener {}; use the password_file and acl_file options instead of the file plugins.",
                    listener.port,
                )));
            }
            let builtin = self.security_for(listener);
            #[cfg(feature = "external-auth")]
            if listener
                .external_plugin
                .is_some_and(|id| self.external_plugins[id].library == mqx_extauth::Library::Kms)
            {
                let tls = &listener.tls;
                let problem = if listener.protocol == ListenerProtocol::HttpApi
                    || tls.certfile.is_none()
                    || tls.keyfile.is_none()
                {
                    Some("requires an MQTT or WebSocket listener with certfile and keyfile")
                } else if builtin.acl_file.is_none() {
                    Some("requires an explicit acl_file")
                } else if builtin.password_file.is_some() {
                    Some("cannot be combined with password_file")
                } else if self.allow_anonymous_for(listener) {
                    Some("requires anonymous access to be disabled")
                } else if builtin.allow_zero_length_clientid {
                    Some("requires allow_zero_length_clientid false")
                } else if listener.use_username_as_clientid
                    || tls.use_identity_as_username
                    || tls.use_subject_as_username
                {
                    Some("cannot be combined with username or client ID rewriting")
                } else {
                    None
                };
                if let Some(problem) = problem {
                    return Err(ServerError::Arguments(format!(
                        "mqext-kms on listener {} {problem}.",
                        listener.port,
                    )));
                }
            }
            check_paths(
                "password_file",
                [
                    global.password_file.as_deref(),
                    local.password_file.as_deref(),
                    builtin.password_file.as_deref(),
                ],
            )?;
            check_paths(
                "acl_file",
                [
                    global.acl_file.as_deref(),
                    local.acl_file.as_deref(),
                    builtin.acl_file.as_deref(),
                ],
            )?;
        }
        Ok(())
    }
}

// plugin_basic_auth.c and plugin_acl_check.c: a v5 file callback's decisive
// result stops the chain. Do not discard different files whose load failures or
// callback ordering matter. Repeated callbacks using the very same file can be
// represented by one policy; the ACL callback without a file is inert here.
fn check_paths<const N: usize>(name: &str, paths: [Option<&Path>; N]) -> Result<(), ServerError> {
    let mut paths = paths.into_iter().flatten();
    if let Some(first) = paths.next()
        && paths.any(|other| other.as_os_str() != first.as_os_str())
    {
        return Err(ServerError::Arguments(format!(
            "Cannot combine different '{name}' paths in overlapping file plugin or built-in callbacks."
        )));
    }
    Ok(())
}

pub(super) struct Plugin {
    name: Option<Arc<str>>,
    kind: Kind,
    global: bool,
    listeners: BTreeSet<usize>,
}

pub(super) struct Reference {
    name: String,
    listener: usize,
    path: PathBuf,
    scope: String,
}

enum Kind {
    DynamicSecurity {
        config_file: Option<PathBuf>,
        password_init_file: Option<PathBuf>,
    },
    PasswordFile(Option<PathBuf>),
    AclFile(Option<PathBuf>),
    SparkplugAware,
    #[cfg(feature = "external-auth")]
    External(ExternalPluginConfig),
}

impl Kind {
    fn label(&self) -> &'static str {
        match self {
            Self::DynamicSecurity { .. } => "dynamic-security",
            Self::PasswordFile(_) => "password-file",
            Self::AclFile(_) => "acl-file",
            Self::SparkplugAware => "sparkplug-aware",
            #[cfg(feature = "external-auth")]
            Self::External(plugin) => plugin.library.label(),
        }
    }

    fn set_option(&mut self, key: &str, value: &str) -> ParseResult<()> {
        match self {
            Self::DynamicSecurity {
                config_file,
                password_init_file,
            } => {
                let slot = if key.eq_ignore_ascii_case("config_file") {
                    Some(config_file)
                } else if key.eq_ignore_ascii_case("password_init_file") {
                    Some(password_init_file)
                } else {
                    None
                };
                if let Some(slot) = slot {
                    if slot.is_some() {
                        return Err(format!("Duplicate Dynamic Security option '{key}'.").into());
                    }
                    *slot = Some(option_path(key, value)?);
                }
            }
            // plugins/{password-file,acl-file}/plugin.c: handle_options compares
            // keys case-sensitively and keeps the last value for its one option.
            Self::PasswordFile(file) if key == "password_file" => {
                *file = Some(option_path(key, value)?)
            }
            Self::AclFile(file) if key == "acl_file" => *file = Some(option_path(key, value)?),
            Self::SparkplugAware => {}
            // plugin_v4.c: plugin__load_v4 hands every option to the library.
            #[cfg(feature = "external-auth")]
            Self::External(plugin) => plugin.options.push((key.into(), value.into())),
            other => return Err(format!("{}: Unknown option '{key}'.", other.label()).into()),
        }
        Ok(())
    }
}

fn option_path(key: &str, value: &str) -> ParseResult<PathBuf> {
    if value.is_empty() {
        return Err(empty(key));
    }
    if value.contains('\0') {
        return Err(format!("Plugin option '{key}' path contains a NUL byte.").into());
    }
    Ok(value.into())
}

impl Parser {
    pub(super) fn root_plugins(
        &mut self,
        value: Value<'_>,
        path: &Path,
    ) -> Result<(), ServerError> {
        for (index, json) in value
            .array()
            .map_err(|error| error.at_scope(path, "$"))?
            .iter()
            .enumerate()
        {
            self.declare_plugin(Value::new("plugin", json), None)
                .map_err(|error| error.at_scope(path, &format!("$.plugins[{index}]")))?;
        }
        Ok(())
    }

    pub(super) fn listener_plugins(
        &mut self,
        value: Value<'_>,
        listener: usize,
        path: &Path,
        scope: &str,
    ) -> Result<(), ServerError> {
        for (index, json) in value
            .array()
            .map_err(|error| error.at_scope(path, scope))?
            .iter()
            .enumerate()
        {
            let scope = format!("{scope}.plugins[{index}]");
            let value = Value::new("plugin", json);
            if json.is_string() {
                let name = value.text().map_err(|error| error.at_scope(path, &scope))?;
                if !self.reloading {
                    self.plugin_references.push(Reference {
                        name: name.into(),
                        listener,
                        path: path.into(),
                        scope,
                    });
                }
            } else {
                self.declare_plugin(value, Some(listener))
                    .map_err(|error| error.at_scope(path, &scope))?;
            }
        }
        Ok(())
    }

    fn declare_plugin(&mut self, value: Value<'_>, listener: Option<usize>) -> ParseResult<()> {
        let object = value.object()?;
        for name in object.keys() {
            if !matches!(
                name.as_str(),
                "name" | "path" | "options" | "deny_special_chars"
            ) {
                return Err(format!("Unknown configuration variable '{name}'.").into());
            }
        }
        let path = required(object, "path")?.text()?;
        let name = member(object, "name").map(Value::text).transpose()?;
        let deny_special_chars = member(object, "deny_special_chars")
            .map(Value::boolean)
            .transpose()?;
        let options = member(object, "options").map(Value::object).transpose()?;
        let options = options.into_iter().flatten().map(|(key, json)| {
            if key.is_empty() {
                return Err(ParseError("A plugin option name must not be empty.".into()));
            }
            Ok((key.as_str(), Value::new(key, json).raw_text()?))
        });
        // On SIGHUP the schema is still checked, but the initialized plugins
        // and their locations/attachments/options remain the startup ones.
        if self.reloading {
            for option in options {
                option?;
            }
            return Ok(());
        }
        let index = self.load_plugin(value.name, name, path)?;
        let loaded = &mut self.plugins[index];
        if let Some(listener) = listener {
            loaded.listeners.insert(listener);
        } else {
            loaded.global = name.is_none();
        }
        // Stock v5 callbacks ignore this option in both builds. Still check
        // its JSON type above; only external v2-v4 callbacks use the value.
        #[cfg(not(feature = "external-auth"))]
        let _ = deny_special_chars;
        #[cfg(feature = "external-auth")]
        if let (Some(deny), Kind::External(plugin)) = (deny_special_chars, &mut loaded.kind) {
            if plugin.library == mqx_extauth::Library::Kms {
                return Err("mqext-kms does not accept deny_special_chars; use acl_file for topic authorization.".into());
            }
            plugin.deny_special_chars = deny;
        }
        for option in options {
            let (key, text) = option?;
            loaded.kind.set_option(key, text)?;
        }
        Ok(())
    }

    fn attach_plugin(&mut self, name: &str, listener: usize) -> ParseResult<()> {
        let index = self
            .named_plugins
            .get(name)
            .copied()
            .ok_or_else(|| format!("Plugin '{name}' is not declared."))?;
        let loaded = &mut self.plugins[index];
        if !loaded.listeners.insert(listener) {
            if matches!(&loaded.kind, Kind::DynamicSecurity { .. }) {
                return Err("Dynamic security plugin can currently only be loaded once.".into());
            }
            return Err(format!("Plugin '{name}' is already attached to this listener.").into());
        }
        Ok(())
    }

    fn load_plugin(
        &mut self,
        directive: &str,
        name: Option<&str>,
        path: &str,
    ) -> ParseResult<usize> {
        if let Some(name) = name
            && self.named_plugins.contains_key(name)
        {
            return Err(format!("Duplicate plugin name '{name}'.").into());
        }
        if path.is_empty() {
            return Err(match name {
                Some(name) => format!("Missing plugin path for plugin name '{name}'.").into(),
                None => empty(directive),
            });
        }
        if path.contains('\0') {
            return Err(unsupported(directive, "plugin path contains a NUL byte"));
        }
        // The distribution basename selects a Rust implementation; nothing at
        // the library path is opened. plugins/*/CMakeLists.txt and plugin.mk.
        let basename = path.rsplit(std::path::is_separator).next().unwrap_or(path);
        let kind = match basename.rsplit_once('.') {
            Some(("mosquitto_dynamic_security", "so" | "dll" | "dylib")) => Kind::DynamicSecurity {
                config_file: None,
                password_init_file: None,
            },
            Some(("mosquitto_password_file", "so" | "dll")) => Kind::PasswordFile(None),
            Some(("mosquitto_acl_file", "so" | "dll")) => Kind::AclFile(None),
            Some(("mosquitto_sparkplug_aware", "so" | "dll")) => Kind::SparkplugAware,
            #[cfg(not(feature = "external-auth"))]
            _ => {
                return Err(format!("Plugin '{path}' is not available in the lite build.").into());
            }
            #[cfg(feature = "external-auth")]
            _ => match mqx_extauth::Library::from_path(path) {
                Some(library) => Kind::External(ExternalPluginConfig {
                    path: path.into(),
                    library,
                    options: Vec::new(),
                    // conf.c: config__plugin_load sets the default.
                    deny_special_chars: true,
                }),
                None => return Err(unsupported(directive, &format!("plugin '{path}'"))),
            },
        };
        let index = self.plugins.len();
        let name = name.map(Arc::from);
        if let Some(name) = &name {
            self.named_plugins.insert(Arc::clone(name), index);
        }
        self.plugins.push(Plugin {
            name,
            kind,
            global: false,
            listeners: BTreeSet::new(),
        });
        Ok(index)
    }

    pub(super) fn finish_plugins(&mut self) -> Result<(), ServerError> {
        for Reference {
            name,
            listener,
            path,
            scope,
        } in std::mem::take(&mut self.plugin_references)
        {
            self.attach_plugin(&name, listener)
                .map_err(|error: ParseError| error.at_scope(&path, &scope))?;
        }
        let config = &mut self.config;
        for plugin in self.plugins.drain(..) {
            let label = plugin.kind.label();
            // plugin_init.c skips library loading for unused names, then rejects
            // their uninitialized plugin version during security initialization.
            if !plugin.global && plugin.listeners.is_empty() {
                let name = plugin.name.as_deref().unwrap_or(label);
                return Err(ServerError::Arguments(format!(
                    "Plugin '{name}' must be attached to a listener via its 'plugins' array."
                )));
            }
            if config.local_only
                && !plugin.global
                && !matches!(&plugin.kind, Kind::DynamicSecurity { .. })
            {
                // listeners.c: listeners__start_local_only replaces implicit
                // listeners rather than activating their configured callbacks.
                return Err(ServerError::Arguments(format!(
                    "Plugin '{label}' requires an active listener."
                )));
            }
            let local = (!config.local_only).then_some(&plugin.listeners);
            match plugin.kind {
                Kind::DynamicSecurity {
                    config_file,
                    password_init_file,
                } => {
                    let Some(config_file) = config_file else {
                        config.notices.push("Warning: Dynamic security plugin has no 'config_file' option. The plugin will not be activated.".into());
                        continue;
                    };
                    if config.dynamic_security.is_some() {
                        return Err(ServerError::Arguments(
                            "Error: Dynamic security plugin can currently only be loaded once."
                                .into(),
                        ));
                    }
                    let dynamic = DynamicSecurityConfig {
                        config_file,
                        password_init_file,
                        // plugin_basic_auth.c and plugin_acl_check.c call global
                        // callbacks first; mosquitto.c loads v5 plugins before built-ins.
                        before_file: plugin.global || config.per_listener_settings,
                    };
                    apply_to_listeners(config, plugin.global, local, |listener| {
                        listener.dynamic_security = Some(dynamic.clone());
                        Ok(())
                    })?;
                    config.dynamic_security = Some(dynamic);
                }
                Kind::SparkplugAware => {
                    apply_to_listeners(config, plugin.global, local, |listener| {
                        if listener.sparkplug_aware {
                            return Err(ServerError::Arguments(format!(
                                "Cannot combine overlapping sparkplug-aware plugins on listener {}.",
                                listener.port,
                            )));
                        }
                        listener.sparkplug_aware = true;
                        Ok(())
                    })?;
                    config.sparkplug_aware |= plugin.global;
                }
                #[cfg(feature = "external-auth")]
                Kind::External(external) => {
                    let id = config.external_plugins.len();
                    apply_to_listeners(config, plugin.global, local, |listener| {
                        if listener.external_plugin.is_some() {
                            return Err(ServerError::Arguments(format!(
                                "Cannot combine two auth plugins on listener {}.",
                                listener.port,
                            )));
                        }
                        listener.external_plugin = Some(id);
                        Ok(())
                    })?;
                    config.external_plugins.push(external);
                    // broker_control.c: add_plugin_info skips plugins without a
                    // name, which v2-v4 libraries never set.
                    continue;
                }
                kind => {
                    let apply = |files: &mut FilePlugins| {
                        match &kind {
                            Kind::PasswordFile(path) => {
                                let Some(path) = path else {
                                    return Err(ServerError::Arguments(
                                        "password-file requires a 'password_file' plugin option."
                                            .into(),
                                    ));
                                };
                                check_paths(
                                    "password_file",
                                    [files.password_file.as_deref(), Some(path)],
                                )?;
                                files.password_file.get_or_insert_with(|| path.clone());
                            }
                            Kind::AclFile(path) => {
                                files.acl_declared = true;
                                check_paths(
                                    "acl_file",
                                    [files.acl_file.as_deref(), path.as_deref()],
                                )?;
                                if let Some(path) = path {
                                    files.acl_file.get_or_insert_with(|| path.clone());
                                }
                            }
                            _ => unreachable!(),
                        }
                        Ok(())
                    };
                    if plugin.global {
                        apply(&mut config.security.file_plugins)?;
                    } else {
                        apply_to_listeners(config, false, local, |listener| {
                            apply(&mut listener.security.file_plugins)
                        })?;
                    }
                }
            }
            // broker_control.c lists db.plugins in declaration order. Explicit
            // v5 plugins do not set pid->listener, even for a listener attachment.
            config.plugin_inventory.push(label);
        }
        config.validate_plugins()
    }
}

fn apply_to_listeners(
    config: &mut ServerConfig,
    global: bool,
    local: Option<&BTreeSet<usize>>,
    mut apply: impl FnMut(&mut ListenerConfig) -> Result<(), ServerError>,
) -> Result<(), ServerError> {
    if global {
        for listener in &mut config.listeners {
            apply(listener)?;
        }
    } else if let Some(local) = local {
        // Match the previous full scan's listener order, even for a mix of
        // inline declarations and named references resolved after parsing.
        for &index in local {
            apply(&mut config.listeners[index])?;
        }
    }
    Ok(())
}
