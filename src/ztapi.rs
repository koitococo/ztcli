use serde::{Deserialize, Serialize};
use url::Url;

pub mod types {
  use std::fmt::Display;

  use serde::{Deserialize, Serialize};

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct ControllerNetwork {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<std::collections::HashMap<String, String>>,
    #[serde(rename = "creationTime", default, skip_serializing_if = "Option::is_none")]
    pub creation_time: Option<f64>,
    #[serde(rename = "enableBroadcast", default, skip_serializing_if = "Option::is_none")]
    pub enable_broadcast: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "ipAssignmentPools", default, skip_serializing_if = "Vec::is_empty")]
    pub ip_assignment_pools: Vec<ControllerNetworkIpAssignmentPoolsItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<i64>,
    #[serde(rename = "multicastLimit", default, skip_serializing_if = "Option::is_none")]
    pub multicast_limit: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nwid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objtype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private: Option<bool>,
    #[serde(rename = "remoteTraceLevel", default, skip_serializing_if = "Option::is_none")]
    pub remote_trace_level: Option<i64>,
    #[serde(rename = "remoteTraceTarget", default, skip_serializing_if = "Option::is_none")]
    pub remote_trace_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ControllerNetworkRoutesItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<std::collections::HashMap<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<std::collections::HashMap<String, serde_json::Value>>,
    #[serde(rename = "v4AssignMode", default, skip_serializing_if = "Option::is_none")]
    pub v4_assign_mode: Option<ControllerNetworkV4AssignMode>,
    #[serde(rename = "v6AssignMode", default, skip_serializing_if = "Option::is_none")]
    pub v6_assign_mode: Option<ControllerNetworkV6AssignMode>,
  }

  impl Display for ControllerNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      write!(
        f,
        "ControllerNetwork: {}",
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "Invalid JSON".to_string())
      )
    }
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct ControllerNetworkIpAssignmentPoolsItem {
    #[serde(rename = "ipRangeEnd", default, skip_serializing_if = "Option::is_none")]
    pub ip_range_end: Option<String>,
    #[serde(rename = "ipRangeStart", default, skip_serializing_if = "Option::is_none")]
    pub ip_range_start: Option<String>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct ControllerNetworkMember {
    #[serde(rename = "activeBridge", default, skip_serializing_if = "Option::is_none")]
    pub active_bridge: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(rename = "ipAssignments", default, skip_serializing_if = "Vec::is_empty")]
    pub ip_assignments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nwid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(rename = "vMajor", default, skip_serializing_if = "Option::is_none")]
    pub v_major: Option<i64>,
    #[serde(rename = "vMinor", default, skip_serializing_if = "Option::is_none")]
    pub v_minor: Option<i64>,
    #[serde(rename = "vProto", default, skip_serializing_if = "Option::is_none")]
    pub v_proto: Option<i64>,
    #[serde(rename = "vRev", default, skip_serializing_if = "Option::is_none")]
    pub v_rev: Option<i64>,
  }

  impl Display for ControllerNetworkMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      write!(
        f,
        "ControllerNetworkMember: {}",
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "Invalid JSON".to_string())
      )
    }
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct ControllerNetworkRoutesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct ControllerNetworkV4AssignMode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zt: Option<bool>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct ControllerNetworkV6AssignMode {
    #[serde(rename = "6plane", default, skip_serializing_if = "Option::is_none")]
    pub _6plane: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc4193: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zt: Option<bool>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct ControllerStatus {
    #[serde(rename = "apiVersion", default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<bool>,
  }

  impl Display for ControllerStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      write!(
        f,
        "ControllerStatus: {}",
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "Invalid JSON".to_string())
      )
    }
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct Network {
    #[serde(rename = "allowDefault", default, skip_serializing_if = "Option::is_none")]
    pub allow_default: Option<bool>,
    #[serde(rename = "allowDNS", default, skip_serializing_if = "Option::is_none")]
    pub allow_dns: Option<bool>,
    #[serde(rename = "allowGlobal", default, skip_serializing_if = "Option::is_none")]
    pub allow_global: Option<bool>,
    #[serde(rename = "allowManaged", default, skip_serializing_if = "Option::is_none")]
    pub allow_managed: Option<bool>,
    #[serde(rename = "assignedAddresses", default, skip_serializing_if = "Vec::is_empty")]
    pub assigned_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<bool>,
    #[serde(rename = "broadcastEnabled", default, skip_serializing_if = "Option::is_none")]
    pub broadcast_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<NetworkSubtype1Dns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<i64>,
    #[serde(rename = "multicastSubscriptions", default, skip_serializing_if = "Vec::is_empty")]
    pub multicast_subscriptions: Vec<NetworkSubtype1MulticastSubscriptionsItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "netconfRevision", default, skip_serializing_if = "Option::is_none")]
    pub netconf_revision: Option<i64>,
    #[serde(rename = "portDeviceName", default, skip_serializing_if = "Option::is_none")]
    pub port_device_name: Option<String>,
    #[serde(rename = "portError", default, skip_serializing_if = "Option::is_none")]
    pub port_error: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<NetworkSubtype1RoutesItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
  }

  impl Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      write!(
        f,
        "Network: {}",
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "Invalid JSON".to_string())
      )
    }
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct NetworkSubtype1Dns {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<String>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct NetworkSubtype1MulticastSubscriptionsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adi: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct NetworkSubtype1RoutesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct Peer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(rename = "isBonded", default, skip_serializing_if = "Option::is_none")]
    pub is_bonded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PeerPathsItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "versionMajor", default, skip_serializing_if = "Option::is_none")]
    pub version_major: Option<i64>,
    #[serde(rename = "versionMinor", default, skip_serializing_if = "Option::is_none")]
    pub version_minor: Option<i64>,
    #[serde(rename = "versionRev", default, skip_serializing_if = "Option::is_none")]
    pub version_rev: Option<i64>,
  }

  impl Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      write!(
        f,
        "Peer: {}",
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "Invalid JSON".to_string())
      )
    }
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct PeerPathsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    #[serde(rename = "lastReceive", default, skip_serializing_if = "Option::is_none")]
    pub last_receive: Option<i64>,
    #[serde(rename = "lastSend", default, skip_serializing_if = "Option::is_none")]
    pub last_send: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred: Option<bool>,
    #[serde(rename = "trustedPathId", default, skip_serializing_if = "Option::is_none")]
    pub trusted_path_id: Option<i64>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct Status {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<StatusConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(rename = "planetWorldId", default, skip_serializing_if = "Option::is_none")]
    pub planet_world_id: Option<i64>,
    #[serde(rename = "planetWorldTimestamp", default, skip_serializing_if = "Option::is_none")]
    pub planet_world_timestamp: Option<i64>,
    #[serde(rename = "publicIdentity", default, skip_serializing_if = "Option::is_none")]
    pub public_identity: Option<String>,
    #[serde(rename = "tcpFallbackActive", default, skip_serializing_if = "Option::is_none")]
    pub tcp_fallback_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "versionBuild", default, skip_serializing_if = "Option::is_none")]
    pub version_build: Option<i64>,
    #[serde(rename = "versionMajor", default, skip_serializing_if = "Option::is_none")]
    pub version_major: Option<i64>,
    #[serde(rename = "versionMinor", default, skip_serializing_if = "Option::is_none")]
    pub version_minor: Option<i64>,
    #[serde(rename = "versionRev", default, skip_serializing_if = "Option::is_none")]
    pub version_rev: Option<i64>,
  }

  impl Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      write!(
        f,
        "Status: {}",
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "Invalid JSON".to_string())
      )
    }
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct StatusConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<StatusConfigSettings>,
  }

  #[derive(Serialize, Deserialize, Debug, Clone)]
  pub struct StatusConfigSettings {
    #[serde(rename = "allowTcpFallbackRelay", default, skip_serializing_if = "Option::is_none")]
    pub allow_tcp_fallback_relay: Option<bool>,
    #[serde(rename = "portMappingEnabled", default, skip_serializing_if = "Option::is_none")]
    pub port_mapping_enabled: Option<bool>,
    #[serde(rename = "primaryPort", default, skip_serializing_if = "Option::is_none")]
    pub primary_port: Option<i64>,
  }
}

#[derive(Clone)]
pub struct Client {
  baseurl: Url,
  token: String,
}

impl Client {
  pub fn new(baseurl: &str, token: &str) -> Self {
    Self {
      baseurl: baseurl.parse().unwrap(),
      token: token.to_string(),
    }
  }

  fn get<T: for<'a> Deserialize<'a>>(&self, path: &str) -> T {
    ureq::get(self.baseurl.join(path).unwrap().to_string())
      .header("X-ZT1-AUTH", self.token.clone())
      .call()
      .inspect_err(|e| {
        let err_msg = match e {
          ureq::Error::StatusCode(code) => match code {
            401 => "unauthorized request".to_string(),
            404 => "resource not found".to_string(),
            _ => format!("unexpected response: {}", code),
          },

          _ => "unknown http error".to_string(),
        };
        panic!("Error during GET {}: {}", path, err_msg);
      })
      .unwrap()
      .body_mut()
      .read_json()
      .unwrap()
  }

  fn post<T: Serialize, R: for<'a> Deserialize<'a>>(&self, path: &str, body: &T) -> R {
    ureq::post(self.baseurl.join(path).unwrap().to_string())
      .header("X-ZT1-AUTH", self.token.clone())
      .send_json(body)
      .inspect_err(|e| {
        let err_msg = match e {
          ureq::Error::StatusCode(code) => match code {
            401 => "unauthorized request".to_string(),
            404 => "resource not found".to_string(),
            _ => format!("unexpected response: {}", code),
          },

          _ => "unknown http error".to_string(),
        };
        panic!("Error during POST {}: {}", path, err_msg);
      })
      .unwrap()
      .body_mut()
      .read_json()
      .unwrap()
  }

  fn delete(&self, path: &str) {
    ureq::delete(self.baseurl.join(path).unwrap().to_string())
      .header("X-ZT1-AUTH", self.token.clone())
      .call()
      .inspect_err(|e| {
        let err_msg = match e {
          ureq::Error::StatusCode(code) => match code {
            401 => "unauthorized request".to_string(),
            404 => "resource not found".to_string(),
            _ => format!("unexpected response: {}", code),
          },

          _ => "unknown http error".to_string(),
        };
        panic!("Error during DELETE {}: {}", path, err_msg);
      })
      .unwrap();
  }

  /// Get Controller Status
  /// Check for controller function and return controller status.
  /// Sends a `GET` request to `/controller`
  pub fn get_controller_status(&self) -> types::ControllerStatus { self.get("/controller") }

  /// List Networks
  /// List IDs of all networks hosted by this controller.
  /// Sends a `GET` request to `/controller/network`
  pub fn get_controller_networks(&self) -> Vec<String> { self.get("/controller/network") }

  /// Get Network by ID
  /// Get details of a network by its ID.
  /// Sends a `GET` request to `/controller/network/{networkID}`
  pub fn get_controller_network(&self, network_id: &str) -> types::ControllerNetwork {
    let path = format!("/controller/network/{}", network_id);
    self.get(&path)
  }

  /// Create or Update a Network
  /// Sends a `POST` request to `/controller/network/{networkID}`
  pub fn set_controller_network(&self, network_id: &str, body: &types::ControllerNetwork) -> types::ControllerNetwork {
    self.post(&format!("/controller/network/{}", network_id), body)
  }

  /// Generate Random Network ID
  /// Create a new network with a random ID.
  /// Sends a `POST` request to `/controller/network/{controllerID}`
  pub fn generate_controller_network(
    &self, controller_id: &str, body: &types::ControllerNetwork,
  ) -> types::ControllerNetwork {
    self.post(&format!("/controller/network/{}", controller_id), body)
  }

  /// List Network Members
  /// JSON object containing all member IDs as keys and their memberRevisionCounter values as values.
  /// Sends a `GET` request to `/controller/network/{networkID}/member`
  pub fn get_controller_network_members(&self, network_id: &str) -> std::collections::HashMap<String, i64> {
    self.get(&format!("/controller/network/{}/member", network_id))
  }

  /// Get Network Member Details by ID
  /// Sends a `GET` request to `/controller/network/{networkID}/member/{nodeID}`
  pub fn get_controller_network_member(&self, network_id: &str, node_id: &str) -> types::ControllerNetworkMember {
    self.get(&format!("/controller/network/{}/member/{}", network_id, node_id))
  }

  pub fn update_controller_network_member(
    &self, network_id: &str, node_id: &str, body: &types::ControllerNetworkMember,
  ) -> types::ControllerNetworkMember {
    self.post(&format!("/controller/network/{}/member/{}", network_id, node_id), body)
  }

  /// Delete a network member by ID.
  /// Sends a `DELETE` request to `/controller/network/{networkID}/member/{nodeID}`
  pub fn delete_controller_network_member(&self, network_id: &str, node_id: &str) {
    self.delete(&format!("/controller/network/{network_id}/member/{node_id}"));
  }

  /// Node status and addressing info
  /// Sends a `GET` request to `/status`
  pub fn get_status(&self) -> types::Status { self.get("/status") }

  /// Get all network memberships
  /// Sends a `GET` request to `/network`
  pub fn get_networks(&self) -> Vec<types::Network> { self.get("/network") }

  /// Get a joined Network membership configuration by Network ID
  /// Sends a `GET` request to `/network/{networkID}`
  pub fn get_network(&self, network_id: &str) -> types::Network { self.get(&format!("/network/{}", network_id)) }

  /// Join a network or update its configuration by Network ID
  /// Sends a `POST` request to `/network/{networkID}`
  pub fn update_network(&self, network_id: &str, body: &types::Network) -> types::Network {
    self.post(&format!("/network/{}", network_id), body)
  }

  /// Leave a network
  /// Sends a `DELETE` request to `/network/{networkID}`
  pub fn delete_network(&self, network_id: &str) -> () { self.delete(&format!("/network/{}", network_id)) }

  /// Get all peers
  /// Sends a `GET` request to `/peer`
  pub fn get_peers(&self) -> Vec<types::Peer> { self.get("/peer") }

  /// Get information about a specific peer by Node ID
  /// Sends a `GET` request to `/peer/{address}`
  pub fn get_peer(&self, address: &str) -> types::Peer { self.get(&format!("/peer/{}", address)) }
}
