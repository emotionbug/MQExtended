use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    AclType, Client, DEFAULT_ACL_TYPES, DynamicSecurity, EncodedPassword, Group, Membership,
    PRIORITY_MAX, Role, Text, array, c_string, index_client_groups, index_role_owners,
    insert_membership, integer, item, memberships_json, parse_json, reclaim_after_removal,
    sort_memberships, string,
};

const UNKNOWN: &str = "Unknown command";
const ROLES_INVALID: &str = "'roles' not an array or missing/invalid rolename";
const INTERNAL_ERROR: &str = "Internal error";

/// Prepared before log submission so replicas never generate salts or receive
/// plaintext credentials. Envelope errors still produce a control response.
#[derive(Clone, Serialize, Deserialize)]
pub struct DynsecRequest {
    commands: Vec<PreparedCommand>,
    connections: Vec<(String, String, Option<String>)>,
}

impl fmt::Debug for DynsecRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynsecRequest")
            .field("commands", &self.commands.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct PreparedCommand {
    name: String,
    correlation: Option<String>,
    body: Result<Value, String>,
    password: PreparedPassword,
}

#[derive(Clone, Default, Serialize, Deserialize)]
enum PreparedPassword {
    #[default]
    Missing,
    Invalid,
    Empty,
    Hashed(EncodedPassword),
}

/// A single QoS 0 response, a dirty flag for the JSON projection and the
/// usernames to disconnect. `None` in the kick set means anonymous clients.
pub struct DynsecResult {
    pub response: Vec<u8>,
    pub changed: bool,
    pub kicks: BTreeSet<Option<String>>,
}

impl DynsecRequest {
    /// `src/control_common.c: mosquitto_control_generic_callback` and
    /// `control__generic_handle_commands` stop on envelope errors, but not on
    /// command-specific errors. cJSON's `correlationData` is a string.
    pub fn prepare(payload: &[u8]) -> Result<Self, getrandom::Error> {
        let mut commands = Vec::new();
        let failure = |name: &str, correlation: Option<String>, error: &str| PreparedCommand {
            name: name.into(),
            correlation,
            body: Err(error.into()),
            password: PreparedPassword::Missing,
        };
        match parse_json(payload) {
            Err(_) => commands.push(failure(UNKNOWN, None, "Payload not valid JSON")),
            Ok(mut json) => {
                let list = json.as_object_mut().and_then(|object| {
                    let (_, value) = object
                        .iter_mut()
                        .find(|(key, _)| key.eq_ignore_ascii_case("commands"))?;
                    value.as_array_mut()
                });
                if let Some(list) = list {
                    let mut last_correlation = None;
                    for value in list.drain(..) {
                        if !value.is_object() {
                            commands.push(failure(
                                UNKNOWN,
                                last_correlation,
                                "Command not an object",
                            ));
                            break;
                        }
                        let Some(name) = string(&value, "command").map(str::to_owned) else {
                            commands.push(failure(UNKNOWN, last_correlation, "Missing command"));
                            break;
                        };
                        let correlation = match item(&value, "correlationData") {
                            None => None,
                            Some(Value::String(data)) => Some(c_string(data).to_owned()),
                            Some(_) => {
                                commands.push(failure(
                                    &name,
                                    None,
                                    "Invalid correlationData data type.",
                                ));
                                break;
                            }
                        };
                        last_correlation.clone_from(&correlation);
                        let uses_password = ["createClient", "modifyClient", "setClientPassword"]
                            .into_iter()
                            .any(|command| name.eq_ignore_ascii_case(command));
                        let password = if uses_password {
                            match item(&value, "password") {
                                None => PreparedPassword::Missing,
                                Some(Value::String(password)) if c_string(password).is_empty() => {
                                    if name.eq_ignore_ascii_case("createClient") {
                                        PreparedPassword::Hashed(EncodedPassword::hash(b"")?)
                                    } else {
                                        PreparedPassword::Empty
                                    }
                                }
                                Some(Value::String(password)) => PreparedPassword::Hashed(
                                    EncodedPassword::hash(password.as_bytes())?,
                                ),
                                Some(_) => PreparedPassword::Invalid,
                            }
                        } else {
                            PreparedPassword::Missing
                        };
                        let Value::Object(mut body) = value else {
                            unreachable!("checked object")
                        };
                        body.retain(|key, _| !key.eq_ignore_ascii_case("password"));
                        commands.push(PreparedCommand {
                            name,
                            correlation,
                            body: Ok(Value::Object(body)),
                            password,
                        });
                    }
                } else {
                    commands.push(failure(UNKNOWN, None, "Invalid/missing commands"));
                }
            }
        }
        Ok(Self {
            commands,
            connections: Vec::new(),
        })
    }

    /// Only client-detail queries need a snapshot of the receiving node's
    /// live connections.
    pub fn needs_connections(&self) -> bool {
        self.commands.iter().any(|command| {
            command.body.as_ref().is_ok_and(|body| {
                command.name.eq_ignore_ascii_case("getClient")
                    || (command.name.eq_ignore_ascii_case("listClients")
                        && item(body, "verbose").and_then(Value::as_bool) == Some(true))
            })
        })
    }

    /// Live connection addresses belong to the receiving broker, not to the
    /// replicated configuration. Only read-only queries use this observation.
    pub fn with_connections(mut self, connections: Vec<(String, String, Option<String>)>) -> Self {
        self.connections = connections;
        self
    }
}

struct Change {
    changed: bool,
    kicks: BTreeSet<Option<String>>,
}

type Reply = Result<Option<(&'static str, Value)>, &'static str>;

impl DynamicSecurity {
    /// Usernames whose live connections `request` can report. `None` means
    /// a client-set edit in the batch can change a verbose list's page, so
    /// every connection is needed.
    /// A verbose list's connection rows are sampled against the receiving
    /// policy; a concurrent client edit can move an unsampled name onto the page.
    pub fn connection_usernames<'a>(
        &'a self,
        request: &'a DynsecRequest,
    ) -> Option<BTreeSet<&'a str>> {
        let mut usernames = BTreeSet::new();
        let mut changes_clients = None;
        for command in &request.commands {
            let Ok(body) = &command.body else {
                continue;
            };
            if command.name.eq_ignore_ascii_case("getClient") {
                // Another command can create this user before the query.
                if let Ok(name) = username(body) {
                    usernames.insert(name);
                }
            } else if command.name.eq_ignore_ascii_case("listClients") && verbose(body) {
                if *changes_clients.get_or_insert_with(|| {
                    request.commands.iter().any(|command| {
                        command.body.is_ok()
                            && (command.name.eq_ignore_ascii_case("createClient")
                                || command.name.eq_ignore_ascii_case("deleteClient"))
                    })
                }) {
                    return None;
                }
                usernames.extend(list_page(&self.clients, body).map(|(name, _)| name.as_str()));
            }
        }
        Some(usernames)
    }

    /// `control.c: dynsec__handle_command`; `config.c: dynsec__config_batch_save`.
    pub fn apply(&mut self, request: DynsecRequest) -> DynsecResult {
        let mut responses = Vec::with_capacity(request.commands.len());
        let mut kicks = BTreeSet::new();
        let mut changed = false;
        for command in request.commands {
            let mut change = Change {
                changed: false,
                kicks: BTreeSet::new(),
            };
            let mut response = match command.body {
                Ok(body) => match self.command(
                    &command.name,
                    &body,
                    command.password,
                    &request.connections,
                    &mut change,
                ) {
                    Ok(Some((name, data))) => json!({"command": name, "data": data}),
                    Ok(None) => json!({"command": command.name}),
                    Err(error) => json!({"command": command.name, "error": error}),
                },
                Err(error) => json!({"command": command.name, "error": error}),
            };
            if let Some(correlation) = command.correlation {
                response["correlationData"] = json!(correlation);
            }
            responses.push(response);
            if change.changed {
                self.change_index = self.change_index.wrapping_add(1);
                changed = true;
            }
            kicks.append(&mut change.kicks);
        }
        DynsecResult {
            response: serde_json::to_vec(&json!({"responses": responses}))
                .expect("JSON values serialize"),
            changed,
            kicks,
        }
    }

    fn command(
        &mut self,
        name: &str,
        body: &Value,
        password: PreparedPassword,
        connections: &[(String, String, Option<String>)],
        change: &mut Change,
    ) -> Reply {
        match name.to_ascii_lowercase().as_str() {
            // default_acl.c: dynsec__process_{get,set}_default_acl_access.
            "setdefaultaclaccess" => {
                let acls = array(body, "acls").ok_or("Missing/invalid actions array")?;
                for acl in acls {
                    if let Some(kind) = string(acl, "acltype")
                        && let Some(index) = DEFAULT_ACL_TYPES
                            .iter()
                            .position(|name| name.eq_ignore_ascii_case(kind))
                        && let Some(allow) = item(acl, "allow").and_then(Value::as_bool)
                    {
                        self.defaults[index] = allow;
                    }
                }
            }
            "getdefaultaclaccess" => {
                return Ok(Some((
                    "getDefaultACLAccess",
                    json!({
                        "acls": DEFAULT_ACL_TYPES.into_iter().zip(self.defaults).map(|(kind, allow)| json!({"acltype":kind,"allow":allow})).collect::<Vec<_>>()
                    }),
                )));
            }
            // details.c: dynsec_details__process_get.
            "getdetails" => {
                return Ok(Some((
                    "getDetails",
                    json!({
                        "clientCount": self.clients.len(), "groupCount": self.groups.len(),
                        "roleCount": self.roles.len(), "changeIndex": self.change_index,
                    }),
                )));
            }
            "createclient" => self.create_client(body, password)?,
            "modifyclient" => self.modify_client(body, password, change)?,
            "deleteclient" => {
                // clients.c: dynsec_clients__process_delete does not validate UTF-8.
                let name = string(body, "username").ok_or("Invalid/missing username")?;
                let client = self.clients.remove(name).ok_or("Client not found")?;
                index_client_groups(&mut self.groups, name, &client.groups, &[]);
                index_role_owners(&mut self.roles, name, &client.roles, &[], false);
                change.kick(name);
            }
            "getclient" => {
                let name = username(body)?;
                let client = self.clients.get(name).ok_or("Client not found")?;
                return Ok(Some((
                    "getClient",
                    json!({"client": client_response(name, client, connections)}),
                )));
            }
            "listclients" => {
                return Ok(Some((
                    "listClients",
                    list(&self.clients, "clients", body, |page| {
                        let mut active: HashMap<&str, Vec<_>> = page
                            .clone()
                            .map(|(name, _)| (name.as_str(), Vec::new()))
                            .collect();
                        if !active.is_empty() {
                            for connection in connections {
                                if let Some(rows) = active.get_mut(connection.0.as_str()) {
                                    rows.push(connection);
                                }
                            }
                        }
                        page.map(|(name, client)| {
                            client_response(name, client, active.remove(name.as_str()).unwrap())
                        })
                        .collect()
                    }),
                )));
            }
            "enableclient" | "disableclient" => {
                let username = username(body)?;
                let client = self.clients.get_mut(username).ok_or("Client not found")?;
                client.disabled = name.eq_ignore_ascii_case("disableclient");
                if client.disabled {
                    change.kick(username);
                }
            }
            "setclientid" => {
                let username = username(body)?;
                let id = optional_string(body, "clientid", "Invalid/missing client ID")?;
                validate_text(id.unwrap_or_default(), "Client ID not valid UTF-8")?;
                let client = self.clients.get_mut(username).ok_or("Client not found")?;
                client.client_id = id.filter(|id| !id.is_empty()).map(str::to_owned);
                change.kick(username);
            }
            "setclientpassword" => {
                let username = username(body)?;
                let password = match password {
                    PreparedPassword::Hashed(password) => password,
                    PreparedPassword::Empty => return Err("Empty password is not allowed"),
                    _ => return Err("Invalid/missing password"),
                };
                self.clients
                    .get_mut(username)
                    .ok_or("Client not found")?
                    .password = Some(password);
                change.kick(username);
            }
            "addclientrole" | "removeclientrole" => {
                let username = username(body)?;
                let role = role_name(body)?;
                let client = self.clients.get_mut(username).ok_or("Client not found")?;
                let role_state = self.roles.get_mut(role).ok_or("Role not found")?;
                if name.eq_ignore_ascii_case("addclientrole") {
                    if !insert_membership(
                        &mut client.roles,
                        role,
                        integer(body, "priority", -1).min(PRIORITY_MAX),
                    ) {
                        return Err(INTERNAL_ERROR);
                    }
                    role_state.clients.insert(username.to_owned());
                } else {
                    remove_membership(&mut client.roles, role);
                    role_state.clients.remove(username);
                }
                change.kick(username);
            }
            "creategroup" => self.create_group(body)?,
            "modifygroup" => self.modify_group(body, change)?,
            "deletegroup" => {
                let group = group_name(body)?;
                if self.anonymous_group.as_deref() == Some(group) {
                    return Err("Deleting the anonymous group is forbidden");
                }
                let removed = self.groups.remove(group).ok_or("Group not found")?;
                index_role_owners(&mut self.roles, group, &removed.roles, &[], true);
                for (username, _) in removed.members {
                    change.kick(&username);
                    let client = self.clients.get_mut(&username).expect("indexed client");
                    remove_membership(&mut client.groups, group);
                }
            }
            "getgroup" => {
                let name = group_name(body)?;
                let group = self.groups.get(name).ok_or("Group not found")?;
                return Ok(Some((
                    "getGroup",
                    json!({"group": group.json(name, false)}),
                )));
            }
            "listgroups" => {
                return Ok(Some((
                    "listGroups",
                    list(&self.groups, "groups", body, |page| {
                        page.map(|(name, group)| group.json(name, false)).collect()
                    }),
                )));
            }
            "setanonymousgroup" => {
                let group = group_name(body)?;
                if !self.groups.contains_key(group) {
                    return Err("Group not found");
                }
                self.anonymous_group = Some(group.into());
                change.kicks.insert(None);
            }
            "getanonymousgroup" => {
                return Ok(Some((
                    "getAnonymousGroup",
                    json!({"group": {"groupname": self.anonymous_group.as_deref().unwrap_or_default()}}),
                )));
            }
            "addgroupclient" | "removegroupclient" => {
                let username = username(body)?;
                let group = group_name(body)?;
                // groups.c: both operations kick even if the membership edit fails.
                change.kick(username);
                let client = self.clients.get_mut(username).ok_or("Client not found")?;
                let group_state = self.groups.get_mut(group).ok_or("Group not found")?;
                if name.eq_ignore_ascii_case("addgroupclient") {
                    let priority = priority(body);
                    if !insert_membership(&mut client.groups, group, priority) {
                        return Err("Client is already in this group");
                    }
                    group_state.members.insert(username.to_owned(), priority);
                } else {
                    remove_membership(&mut client.groups, group);
                    group_state.members.remove(username);
                }
            }
            "addgrouprole" | "removegrouprole" => {
                let group = group_name(body)?;
                let role = role_name(body)?;
                let group_state = self.groups.get_mut(group).ok_or("Group not found")?;
                let role_state = self.roles.get_mut(role).ok_or("Role not found")?;
                if name.eq_ignore_ascii_case("addgrouprole") {
                    if !insert_membership(&mut group_state.roles, role, priority(body)) {
                        return Err("Group is already in this role");
                    }
                    role_state.groups.insert(group.to_owned());
                } else {
                    remove_membership(&mut group_state.roles, role);
                    role_state.groups.remove(group);
                }
                self.kick_group(group, change);
            }
            "createrole" => self.create_role(body)?,
            "modifyrole" => self.modify_role(body, change)?,
            "deleterole" => {
                let role = role_name(body)?;
                let removed = self.roles.remove(role).ok_or("Role not found")?;
                self.kick_role(&removed, change);
                for username in removed.clients {
                    let client = self.clients.get_mut(&username).expect("indexed client");
                    remove_membership(&mut client.roles, role);
                }
                for groupname in removed.groups {
                    let group = self.groups.get_mut(&groupname).expect("indexed group");
                    remove_membership(&mut group.roles, role);
                }
            }
            "getrole" => {
                let name = role_name(body)?;
                let role = self.roles.get(name).ok_or("Role not found")?;
                return Ok(Some(("getRole", json!({"role": role.json(name)}))));
            }
            "listroles" => {
                return Ok(Some((
                    "listRoles",
                    list(&self.roles, "roles", body, |page| {
                        page.map(|(name, role)| role.json(name)).collect()
                    }),
                )));
            }
            "addroleacl" | "removeroleacl" => {
                self.change_role_acl(body, name.eq_ignore_ascii_case("addroleacl"), change)?
            }
            _ => return Err(UNKNOWN),
        }
        change.changed = true;
        Ok(None)
    }

    // clients.c: dynsec_clients__process_create, dynsec_clients__process_modify.
    fn create_client(
        &mut self,
        body: &Value,
        password: PreparedPassword,
    ) -> Result<(), &'static str> {
        let name = checked_name(
            body,
            "username",
            "Invalid/missing username",
            "Username not valid UTF-8",
            Some("Empty username"),
        )?;
        let password = match password {
            PreparedPassword::Missing => None,
            PreparedPassword::Invalid | PreparedPassword::Empty => {
                return Err("Invalid/missing password");
            }
            PreparedPassword::Hashed(password) => Some(password),
        };
        let id = optional_string(body, "clientid", "Invalid/missing client id")?;
        validate_text(id.unwrap_or_default(), "Client ID not valid UTF-8")?;
        let text = create_text(body)?;
        if self.clients.contains_key(name) {
            return Err("Client already exists");
        }
        let roles = self.command_roles(body, ROLES_INVALID)?.unwrap_or_default();
        let mut groups = Vec::new();
        let mut seen = BTreeSet::new();
        for group in array(body, "groups").unwrap_or_default() {
            if let Some(name) = string(group, "groupname") {
                if !self.groups.contains_key(name) {
                    return Err("Group not found");
                }
                if !seen.insert(name) {
                    return Err(INTERNAL_ERROR);
                }
                groups.push(Membership {
                    name: name.to_owned(),
                    priority: integer(group, "priority", -1).min(PRIORITY_MAX),
                });
            }
        }
        sort_memberships(&mut groups);
        index_role_owners(&mut self.roles, name, &[], &roles, false);
        index_client_groups(&mut self.groups, name, &[], &groups);
        self.clients.insert(
            name.into(),
            Client {
                text,
                client_id: id.filter(|id| !id.is_empty()).map(str::to_owned),
                disabled: false,
                password,
                roles,
                groups,
            },
        );
        Ok(())
    }

    fn modify_client(
        &mut self,
        body: &Value,
        password: PreparedPassword,
        change: &mut Change,
    ) -> Result<(), &'static str> {
        let name = username(body)?;
        if !self.clients.contains_key(name) {
            return Err("Client not found");
        }
        let roles = self.command_roles(body, ROLES_INVALID)?;
        let groups = array(body, "groups")
            .map(|members| {
                let mut result = Vec::new();
                let mut seen = BTreeSet::new();
                for member in members.iter().filter(|member| member.is_object()) {
                    let group = string(member, "groupname")
                        .ok_or("'groups' contains an object with an invalid 'groupname'")?;
                    if !self.groups.contains_key(group) {
                        return Err(
                            "'groups' contains an object with a 'groupname' that does not exist",
                        );
                    }
                    if seen.insert(group) {
                        result.push(Membership {
                            name: group.to_owned(),
                            priority: integer(member, "priority", -1).min(PRIORITY_MAX),
                        });
                    }
                }
                sort_memberships(&mut result);
                Ok(result)
            })
            .transpose()?;
        let client = self.clients.get_mut(name).expect("checked client");
        if let Some(id) = string(body, "clientid") {
            client.client_id = (!id.is_empty()).then(|| id.to_owned());
        }
        if let PreparedPassword::Hashed(password) = password {
            client.password = Some(password);
        }
        client.text.update(body);
        if let Some(roles) = roles {
            index_role_owners(&mut self.roles, name, &client.roles, &roles, false);
            client.roles = roles;
        }
        if let Some(groups) = groups {
            index_client_groups(&mut self.groups, name, &client.groups, &groups);
            client.groups = groups;
        }
        change.kick(name);
        Ok(())
    }

    // groups.c: dynsec_groups__process_create, dynsec_groups__process_modify.
    fn create_group(&mut self, body: &Value) -> Result<(), &'static str> {
        let name = checked_name(
            body,
            "groupname",
            "Invalid/missing groupname",
            "Group name not valid UTF-8",
            Some("Empty groupname"),
        )?;
        let text = create_text(body)?;
        if self.groups.contains_key(name) {
            return Err("Group already exists");
        }
        let roles = self
            .command_roles(body, INTERNAL_ERROR)?
            .unwrap_or_default();
        index_role_owners(&mut self.roles, name, &[], &roles, true);
        self.groups.insert(
            name.into(),
            Group {
                text,
                roles,
                ..Group::default()
            },
        );
        Ok(())
    }

    fn modify_group(&mut self, body: &Value, change: &mut Change) -> Result<(), &'static str> {
        let name = group_name(body)?;
        if !self.groups.contains_key(name) {
            return Err("Group not found");
        }
        let roles = self.command_roles(body, ROLES_INVALID)?;
        if let Some(clients) = array(body, "clients") {
            let mut members = Vec::new();
            for member in clients.iter().filter(|member| member.is_object()) {
                let username = string(member, "username")
                    .ok_or("'clients' contains an object with an invalid 'username'")?;
                if !self.clients.contains_key(username) {
                    return Err(
                        "'clients' contains an object with a 'username' that does not exist",
                    );
                }
                members.push((username, priority(member)));
            }
            self.kick_group(name, change);
            let group = self.groups.get_mut(name).expect("checked group");
            for (username, _) in std::mem::take(&mut group.members) {
                let client = self.clients.get_mut(&username).expect("indexed client");
                remove_membership(&mut client.groups, name);
            }
            for (username, priority) in members {
                let client = self.clients.get_mut(username).expect("checked client");
                if insert_membership(&mut client.groups, name, priority) {
                    group.members.insert(username.to_owned(), priority);
                }
            }
        }
        let group = self.groups.get_mut(name).expect("checked group");
        group.text.update(body);
        if let Some(roles) = roles {
            index_role_owners(&mut self.roles, name, &group.roles, &roles, true);
            group.roles = roles;
        }
        self.kick_group(name, change);
        Ok(())
    }

    // roles.c: dynsec_roles__process_create, dynsec_roles__process_modify.
    fn create_role(&mut self, body: &Value) -> Result<(), &'static str> {
        let name = checked_name(
            body,
            "rolename",
            "Invalid/missing rolename",
            "Role name not valid UTF-8",
            Some("Empty rolename"),
        )?;
        let text = create_text(body)?;
        let allow_wildcards = match item(body, "allowwildcardsubs") {
            None => true,
            Some(value) => value.as_bool().ok_or("Invalid allowwildcardsubs")?,
        };
        if self.roles.contains_key(name) {
            return Err("Role already exists");
        }
        self.roles.insert(
            name.into(),
            Role {
                text,
                allow_wildcards,
                acls: Role::load_acls(body).unwrap_or_default(),
                ..Role::default()
            },
        );
        Ok(())
    }

    fn modify_role(&mut self, body: &Value, change: &mut Change) -> Result<(), &'static str> {
        let name = role_name(body)?;
        let role = self.roles.get_mut(name).ok_or("Role does not exist")?;
        role.text.update(body);
        let mut kick = false;
        if let Some(wildcards) = item(body, "allowwildcardsubs").and_then(Value::as_bool) {
            kick = role.allow_wildcards != wildcards;
            role.allow_wildcards = wildcards;
        }
        if let Some(acls) = Role::load_acls(body) {
            role.acls = acls;
            kick = true;
        }
        if kick {
            self.kick_role(&self.roles[name], change);
        }
        Ok(())
    }

    // roles.c: dynsec_roles__process_add_acl, dynsec_roles__process_remove_acl.
    fn change_role_acl(
        &mut self,
        body: &Value,
        add: bool,
        change: &mut Change,
    ) -> Result<(), &'static str> {
        let name = role_name(body)?;
        let role = self.roles.get_mut(name).ok_or("Role not found")?;
        let kind = AclType::parse(string(body, "acltype").ok_or("Invalid/missing acltype")?)
            .ok_or("Unknown acltype")?;
        let topic = string(body, "topic").ok_or("Invalid/missing topic")?;
        validate_text(topic, "Topic not valid UTF-8")?;
        if mqx_topic::validate_topic_filter(topic).is_err() {
            return Err("Invalid ACL topic");
        }
        if add {
            if !role.insert_acl(kind, topic, body) {
                return Err("ACL with this topic already exists");
            }
        } else {
            let index = role
                .acls
                .entries
                .iter()
                .position(|acl| acl.kind == kind && acl.topic == topic)
                .ok_or("ACL not found")?;
            role.acls.remove(index);
        }
        self.kick_role(&self.roles[name], change);
        Ok(())
    }

    // rolelist.c: dynsec_rolelist__load_from_json; unlike config load, errors
    // abort the command. Equal priorities break ties by role/group name.
    fn command_roles(
        &self,
        body: &Value,
        invalid: &'static str,
    ) -> Result<Option<Vec<Membership>>, &'static str> {
        let Some(roles) = item(body, "roles") else {
            return Ok(None);
        };
        let mut memberships = Vec::new();
        let mut seen = BTreeSet::new();
        for member in roles.as_array().ok_or(invalid)? {
            let role = string(member, "rolename").ok_or(invalid)?;
            if !self.roles.contains_key(role) {
                return Err("Role not found");
            }
            if seen.insert(role) {
                memberships.push(Membership {
                    name: role.to_owned(),
                    priority: integer(member, "priority", -1).min(PRIORITY_MAX),
                });
            }
        }
        sort_memberships(&mut memberships);
        Ok(Some(memberships))
    }

    // groups.c: group__kick_all kicks anonymous *instead of* named clients
    // for the anonymous group. roles.c: role__kick_all kicks both.
    fn kick_group(&self, group: &str, change: &mut Change) {
        if self.anonymous_group.as_deref() == Some(group) {
            change.kicks.insert(None);
        } else if let Some(group) = self.groups.get(group) {
            for username in group.members.keys() {
                change.kick(username);
            }
        }
    }

    fn kick_role(&self, role: &Role, change: &mut Change) {
        for username in &role.clients {
            change.kick(username);
        }
        for name in &role.groups {
            if self.anonymous_group.as_deref() == Some(name.as_str()) {
                change.kicks.insert(None);
            }
            if let Some(group) = self.groups.get(name) {
                for username in group.members.keys() {
                    change.kick(username);
                }
            }
        }
    }
}

fn remove_membership(memberships: &mut Vec<Membership>, name: &str) {
    memberships.retain(|member| member.name != name);
    reclaim_after_removal(memberships);
}

impl Change {
    fn kick(&mut self, username: &str) {
        self.kicks
            .insert((!username.is_empty()).then(|| username.to_owned()));
    }
}

fn create_text(body: &Value) -> Result<Text, &'static str> {
    Ok(Text {
        name: optional_string(body, "textname", "Invalid/missing textname")?.map(str::to_owned),
        description: optional_string(body, "textdescription", "Invalid/missing textdescription")?
            .map(str::to_owned),
    })
}

fn optional_string<'a>(
    body: &'a Value,
    key: &str,
    error: &'static str,
) -> Result<Option<&'a str>, &'static str> {
    item(body, key)
        .map(|value| value.as_str().map(c_string).ok_or(error))
        .transpose()
}

fn validate_text(value: &str, error: &'static str) -> Result<(), &'static str> {
    mqx_codec::validate_utf8(value.as_bytes())
        .map(|_| ())
        .map_err(|_| error)
}

fn checked_name<'a>(
    body: &'a Value,
    key: &str,
    missing: &'static str,
    invalid: &'static str,
    empty: Option<&'static str>,
) -> Result<&'a str, &'static str> {
    let name = string(body, key).ok_or(missing)?;
    if name.is_empty()
        && let Some(error) = empty
    {
        return Err(error);
    }
    validate_text(name, invalid)?;
    Ok(name)
}

fn username(body: &Value) -> Result<&str, &'static str> {
    checked_name(
        body,
        "username",
        "Invalid/missing username",
        "Username not valid UTF-8",
        None,
    )
}

fn group_name(body: &Value) -> Result<&str, &'static str> {
    checked_name(
        body,
        "groupname",
        "Invalid/missing groupname",
        "Group name not valid UTF-8",
        None,
    )
}

fn role_name(body: &Value) -> Result<&str, &'static str> {
    checked_name(
        body,
        "rolename",
        "Invalid/missing rolename",
        "Role name not valid UTF-8",
        None,
    )
}

fn priority(body: &Value) -> i32 {
    integer(body, "priority", -1).clamp(-PRIORITY_MAX, PRIORITY_MAX)
}

// clients.c: add_client_to_json, dynsec_connections__all_to_json.
fn client_response<'a>(
    username: &str,
    client: &Client,
    connections: impl IntoIterator<Item = &'a (String, String, Option<String>)>,
) -> Value {
    let mut value = client.json(username);
    value["groups"] = memberships_json(&client.groups, "groupname");
    value["connections"] = Value::Array(
        connections
            .into_iter()
            .filter_map(|(user, id, address)| {
                if user != username
                    || client
                        .client_id
                        .as_ref()
                        .is_some_and(|expected| expected != id)
                {
                    return None;
                }
                Some(if let Some(address) = address {
                    json!({"address": address})
                } else {
                    json!({})
                })
            })
            .collect(),
    );
    value
}

type ListPage<'a, T> = std::iter::Take<std::iter::Skip<btree_map::Iter<'a, String, T>>>;

fn verbose(body: &Value) -> bool {
    item(body, "verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

// clients.c/groups.c/roles.c: dynsec_*__process_list. count=0 still emits the
// first item at offset because Mosquitto counts down after appending it.
fn list_page<'a, T>(entries: &'a BTreeMap<String, T>, body: &Value) -> ListPage<'a, T> {
    let offset = integer(body, "offset", 0).max(0) as usize;
    let count = integer(body, "count", -1);
    let limit = if count < 0 {
        usize::MAX
    } else {
        count.max(1) as usize
    };
    entries.iter().skip(offset).take(limit)
}

fn list<'a, T>(
    entries: &'a BTreeMap<String, T>,
    key: &str,
    body: &Value,
    render: impl FnOnce(ListPage<'a, T>) -> Vec<Value>,
) -> Value {
    let page = list_page(entries, body);
    let rows = if verbose(body) {
        render(page)
    } else {
        page.map(|(name, _)| json!(name)).collect()
    };
    json!({ "totalCount": entries.len(), key: rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_connection_selection_preserves_point_page_and_mixed_batch_replies() {
        let state = DynamicSecurity::parse(
            br#"{"clients":[{"username":"amy"},{"username":"bob"},{"username":"zed"}]}"#,
        )
        .unwrap();
        let connections: Vec<_> = ["amy", "bob", "zed", "new", "unrelated"]
            .into_iter()
            .map(|name| (name.to_owned(), format!("{name}-connection"), None))
            .collect();
        for (commands, expected) in [
            (
                json!([{"command": "getClient", "username": "bob"}]),
                Some(&["bob"][..]),
            ),
            (
                json!([{"command": "getClient", "username": "unrelated"}]),
                Some(&["unrelated"][..]),
            ),
            (
                json!([{"command": "getClient", "username": "bob", "correlationData": false}]),
                Some(&[][..]),
            ),
            (
                json!([{"command": "listClients", "count": 0, "offset": 1, "verbose": true}]),
                Some(&["bob"][..]),
            ),
            (
                json!([{"command": "listClients", "count": 1, "offset": 1}]),
                Some(&[][..]),
            ),
            (
                json!([
                    {"command": "listClients", "count": 1, "offset": 1, "verbose": true},
                    {"command": "GETCLIENT", "username": "zed"}
                ]),
                Some(&["bob", "zed"][..]),
            ),
            (
                json!([
                    {"command": "createClient", "username": "new"},
                    {"command": "getClient", "username": "new"}
                ]),
                Some(&["new"][..]),
            ),
            (
                json!([
                    {"command": "DELETECLIENT", "username": "amy"},
                    {"command": "listClients", "count": 1, "verbose": true}
                ]),
                None,
            ),
        ] {
            let payload = json!({"commands": commands});
            let request = DynsecRequest::prepare(payload.to_string().as_bytes()).unwrap();
            let usernames = state.connection_usernames(&request);
            assert_eq!(
                usernames,
                expected.map(|names| names.iter().copied().collect())
            );
            let selected = connections
                .iter()
                .filter(|(name, _, _)| {
                    usernames
                        .as_ref()
                        .is_none_or(|names| names.contains(name.as_str()))
                })
                .cloned()
                .collect();
            let full = state
                .clone()
                .apply(request.clone().with_connections(connections.clone()));
            let filtered = state.clone().apply(request.with_connections(selected));
            assert_eq!(full.response, filtered.response, "{payload}");
        }
    }

    #[test]
    fn dynamic_policy_removal_reclaims_vectors_and_lists_only_live_rules() {
        let removed = (0..64).map(|i| format!("old-{i:02}"));
        let mut commands = Vec::new();
        let mut rules =
            vec![json!({"acltype": "publishClientSend", "topic": "live", "allow": true})];
        let mut memberships = vec![json!({"rolename": "live"})];
        let mut roles = vec![json!({"rolename": "live"})];
        for name in removed {
            memberships.push(json!({"rolename": name}));
            roles.push(json!({"rolename": name}));
            rules.push(json!({"acltype": "publishClientSend", "topic": name, "allow": true}));
            commands.push(json!({"command": "deleteRole", "rolename": name}));
            commands.push(json!({
                "command": "removeRoleACL", "rolename": "policy",
                "acltype": "publishClientSend", "topic": name,
            }));
        }
        roles.push(json!({"rolename": "policy", "acls": rules}));
        let initial = json!({
            "clients": [{"username": "member", "roles": memberships}],
            "groups": [{"groupname": "group", "roles": memberships}],
            "roles": roles,
        });
        let mut state = DynamicSecurity::parse(initial.to_string().as_bytes()).unwrap();
        commands.push(json!({"command": "getRole", "rolename": "policy"}));
        let request =
            DynsecRequest::prepare(json!({"commands": commands}).to_string().as_bytes()).unwrap();
        let result = state.apply(request);
        let response: Value = serde_json::from_slice(&result.response).unwrap();
        let responses = response["responses"].as_array().unwrap();
        assert!(
            responses
                .iter()
                .all(|response| response.get("error").is_none())
        );
        let rules = responses.last().unwrap()["data"]["role"]["acls"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["topic"], "live");
        for memberships in [&state.clients["member"].roles, &state.groups["group"].roles] {
            assert_eq!(memberships.len(), 1);
            assert_eq!(memberships[0].name, "live");
            assert!(memberships.capacity() <= 16);
        }
        assert!(state.roles["policy"].acls.entries.capacity() <= 16);
    }

    #[test]
    fn dynamic_policy_indexes_match_legacy_compact_snapshot_and_follow_edits() {
        use crate::Access::{Subscribe, Unsubscribe};

        let source = json!({
            "clients": [
                {"username": "amy"},
                {"username": "zed", "roles": [{"rolename": "main"}]},
                {"username": "guest"},
                {"username": "idle"}
            ],
            "groups": [
                {"groupname": "active", "roles": [{"rolename": "main"}],
                 "clients": [{"username": "amy", "priority": 4}]},
                {"groupname": "open", "roles": [{"rolename": "main"}],
                 "clients": [{"username": "guest"}]}
            ],
            "roles": [{"rolename": "main", "acls": [
                {"acltype": "subscribePattern", "topic": "#", "priority": 2, "allow": true},
                {"acltype": "subscribePattern", "topic": "+", "priority": 2, "allow": false},
                {"acltype": "subscribeLiteral", "topic": "exact", "allow": false},
                {"acltype": "subscribeLiteral", "topic": "exact", "priority": 99, "allow": true},
                {"acltype": "unsubscribeLiteral", "topic": "exact", "allow": true}
            ]}],
            "anonymousGroup": "open"
        });
        let original = DynamicSecurity::parse(source.to_string().as_bytes()).unwrap();
        let legacy_groups: BTreeMap<_, _> = original
            .groups
            .iter()
            .map(|(name, group)| (name, (&group.text, &group.roles)))
            .collect();
        let legacy_roles: BTreeMap<_, _> = original
            .roles
            .iter()
            .map(|(name, role)| (name, (&role.text, role.allow_wildcards, &role.acls.entries)))
            .collect();
        let legacy = rmp_serde::to_vec(&(
            &original.clients,
            legacy_groups,
            legacy_roles,
            &original.anonymous_group,
            original.defaults,
            original.change_index,
        ))
        .unwrap();
        assert_eq!(rmp_serde::to_vec(&original).unwrap(), legacy);
        let mut state: DynamicSecurity = rmp_serde::from_slice(&legacy).unwrap();
        assert_eq!(state.to_json().unwrap(), original.to_json().unwrap());
        assert_eq!(
            state.groups["active"].members,
            BTreeMap::from([("amy".into(), 4)])
        );
        assert_eq!(state.roles["main"].clients, BTreeSet::from(["zed".into()]));
        assert_eq!(
            state.roles["main"].groups,
            BTreeSet::from(["active".into(), "open".into()])
        );
        for username in [Some("amy"), Some("zed"), Some("guest"), None] {
            for (topic, access, expected) in [
                ("exact", Subscribe, Some(false)),  // literal beats the pattern
                ("exact", Unsubscribe, Some(true)), // separate literal ACL type
                ("other", Subscribe, Some(true)),   // equal priority: input order
            ] {
                assert_eq!(original.authorize("c", username, topic, access), expected);
                assert_eq!(state.authorize("c", username, topic, access), expected);
            }
        }

        let run = |state: &mut DynamicSecurity, command: Value, kicks: &[Option<&str>]| {
            let request = json!({"commands": [command]});
            let request = DynsecRequest::prepare(request.to_string().as_bytes()).unwrap();
            let result = state.apply(request);
            let reply: Value = serde_json::from_slice(&result.response).unwrap();
            assert!(reply["responses"][0].get("error").is_none(), "{reply}");
            assert_eq!(
                result
                    .kicks
                    .iter()
                    .map(Option::as_deref)
                    .collect::<Vec<_>>(),
                kicks
            );
            reply["responses"][0]["data"].clone()
        };
        run(
            &mut state,
            json!({"command": "removeRoleACL", "rolename": "main",
            "acltype": "subscribeLiteral", "topic": "exact"}),
            &[None, Some("amy"), Some("guest"), Some("zed")],
        );
        assert_eq!(
            state.authorize("c", Some("amy"), "exact", Subscribe),
            Some(true)
        );
        assert_eq!(
            state.authorize("c", Some("amy"), "exact", Unsubscribe),
            Some(true)
        );
        run(
            &mut state,
            json!({"command": "addRoleACL", "rolename": "main",
            "acltype": "subscribeLiteral", "topic": "new", "allow": false}),
            &[None, Some("amy"), Some("guest"), Some("zed")],
        );
        assert_eq!(
            state.authorize("c", Some("amy"), "new", Subscribe),
            Some(false)
        );

        run(
            &mut state,
            json!({"command": "modifyGroup", "groupname": "active",
            "clients": [{"username": "idle", "priority": 3}, {"username": "idle", "priority": 9}]}),
            &[Some("amy"), Some("idle")],
        );
        assert_eq!(
            state.groups["active"].members,
            BTreeMap::from([("idle".into(), 3)])
        );
        run(
            &mut state,
            json!({"command": "modifyClient", "username": "zed",
            "roles": [], "groups": [{"groupname": "active"}]}),
            &[Some("zed")],
        );
        assert!(state.roles["main"].clients.is_empty());
        let group = run(
            &mut state,
            json!({"command": "getGroup", "groupname": "active"}),
            &[],
        );
        assert_eq!(
            group["group"]["clients"],
            json!([{"username": "idle"}, {"username": "zed"}])
        );

        run(
            &mut state,
            json!({"command": "removeGroupRole", "groupname": "open", "rolename": "main"}),
            &[None],
        );
        run(
            &mut state,
            json!({"command": "addGroupRole", "groupname": "open", "rolename": "main"}),
            &[None],
        );
        run(
            &mut state,
            json!({"command": "removeGroupClient", "groupname": "open", "username": "guest"}),
            &[Some("guest")],
        );
        run(
            &mut state,
            json!({"command": "addGroupClient", "groupname": "open", "username": "amy"}),
            &[Some("amy")],
        );
        run(
            &mut state,
            json!({"command": "addClientRole", "username": "guest", "rolename": "main"}),
            &[Some("guest")],
        );
        run(
            &mut state,
            json!({"command": "removeClientRole", "username": "guest", "rolename": "main"}),
            &[Some("guest")],
        );
        run(
            &mut state,
            json!({"command": "createClient", "username": "new", "roles": [{"rolename": "main"}],
            "groups": [{"groupname": "open"}]}),
            &[],
        );
        run(
            &mut state,
            json!({"command": "deleteClient", "username": "new"}),
            &[Some("new")],
        );
        run(
            &mut state,
            json!({"command": "deleteGroup", "groupname": "active"}),
            &[Some("idle"), Some("zed")],
        );
        assert!(state.clients["idle"].groups.is_empty());
        assert!(state.clients["zed"].groups.is_empty());
        run(
            &mut state,
            json!({"command": "deleteRole", "rolename": "main"}),
            &[None, Some("amy")],
        );
        assert!(state.groups["open"].roles.is_empty());
    }
}
