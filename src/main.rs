use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, collections::HashMap, fs::exists, rc::Rc};
mod ztapi;
use crate::ztapi::Client;

fn main() {
  if std::fs::exists(".env").unwrap() {
    dotenvy::dotenv().unwrap();
  }

  Args::parse().apply(())
}

trait Apply {
  type Context;

  fn apply(self, ctx: Self::Context);
}

#[derive(Debug, Parser)]
#[clap(name = "ztcli", version = "0.1.0")]
struct Args {
  #[clap(long = "token", short = 'a', env = "TOKEN")]
  /// Authentication token for the ZeroTier API
  token: Option<String>,

  #[clap(
    long = "token-path",
    short = 'p',
    env = "TOKEN_PATH",
    default_value = "/var/lib/zerotier-one/authtoken.secret"
  )]
  /// Path to the file containing the ZeroTier API authentication token
  token_path: String,

  #[clap(
    long = "endpoint",
    short = 'e',
    env = "ENDPOINT",
    default_value = "http://localhost:9993"
  )]
  /// Base URL for the ZeroTier API endpoint
  endpoint: String,

  #[clap(subcommand)]
  cmd: Command,
}

impl Apply for Args {
  type Context = ();

  fn apply(self, _: Self::Context) {
    match self.cmd {
      Command::Completions(args) => {
        use clap::CommandFactory as _;

        clap_complete::generate(
          args.shell,
          &mut Args::command(),
          std::env::current_exe()
            .unwrap()
            .file_name()
            .map(|v| v.to_string_lossy().to_string())
            .unwrap_or("ztcli".to_string()),
          &mut std::io::stdout(),
        );
      }
      _ => {
        let token = self
          .token
          .clone()
          .or_else(|| {
            std::fs::read_to_string(&self.token_path)
              .inspect_err(|e| eprintln!("Failed to read token: {:?}", e))
              .ok()
          })
          .expect("No token is provided");
        let client = ztapi::Client::new(self.endpoint.as_str(), &token);
        self.cmd.apply(client);
      }
    }
  }
}

#[derive(Debug, Parser)]
enum Command {
  Completions(CompletionsArgs),

  /// Show status of the node
  Status,

  /// Show information about a specific network if network ID is provided; otherwise, list all networks
  Network(NetArgs),

  /// Join a network or Update an existing network
  Join(NetJoinArgs),

  /// Leave a network
  Leave(NetLeaveArgs),

  /// Show information about a specific peer if peer ID is provided; otherwise, list all peers
  PeerInfo(PeerInfoArgs),

  /// Manage controller networks
  Controller(CtrlNetArgs),
}

impl Apply for Command {
  type Context = Client;

  fn apply(self, client: Self::Context) {
    match self {
      Self::Status => {
        eprintln!("Node status: {}", client.get_status());
        eprintln!("Controller status: {}", client.get_controller_status());
      }
      Self::Network(args) => {
        if let Some(network_id) = args.network_id {
          eprintln!("Network information: {}", client.get_network(&network_id));
        } else {
          let r = client.get_networks();
          eprintln!("Networks information: {}", r.len());
          for i in r {
            eprintln!("  {}", i);
          }
        }
      }
      Self::Join(args) => {
        eprintln!("{}", client.update_network(&args.network_id.clone(), &args.into()));
      }
      Self::Leave(args) => {
        client.delete_network(&args.network_id);
        eprintln!("Network deleted successfully");
      }
      Self::PeerInfo(args) => {
        if let Some(peer_id) = args.peer_id {
          let r = client.get_peer(&peer_id);
          eprintln!("Peer information: {}", r);
        } else {
          let r = client.get_peers();
          eprintln!("Peers information: {}", r.len());
          for i in r {
            eprintln!("  {}", i);
          }
        }
      }
      Self::Controller(args) => args.apply(client),
      _ => unreachable!(),
    }
  }
}

#[derive(Debug, Parser)]
struct CompletionsArgs {
  shell: clap_complete::Shell,
}

#[derive(Debug, Parser)]
struct CtrlNetArgs {
  #[clap(long, short)]
  /// ID of the network to operate on
  network_id: Option<String>,

  #[clap(subcommand)]
  cmd: Option<CtrlNetCmds>,
}

#[derive(Serialize, Deserialize, Default)]
struct CtrlNetStates {
  networks: HashMap<String, CtrlNetMemTagStates>,
}

impl Apply for CtrlNetArgs {
  type Context = Client;

  fn apply(self, client: Self::Context) {
    match (self.network_id, self.cmd) {
      (None, None) => {
        let r = client.get_controller_networks();
        eprintln!("Controller networks: {:?}", r.len());
        for i in r {
          eprintln!("  {}", i);
        }
      }
      (Some(network_id), Some(cmd)) => cmd.apply((client, network_id)),
      (Some(network_id), None) => {
        let r = client.get_controller_network(&network_id);
        eprintln!("Network information: {}", r);
      }
      (None, Some(CtrlNetCmds::MemberDelete(_))) => {
        clap::Error::raw(
          clap::error::ErrorKind::MissingRequiredArgument,
          "--network-id is required",
        )
        .exit();
      }
      (None, Some(_)) => {
        eprintln!("Network ID is required when a command is specified");
      }
    }
  }
}

#[derive(Debug, Parser)]
enum CtrlNetCmds {
  /// Create a new network
  Create(Box<CtrlNetParams>),

  /// Update an existing network
  Update(Box<CtrlNetParams>),

  /// Show member info if member ID is provided; otherwise, list all members
  Member(CtrlNetMemArgs),

  /// Update member information
  MemberUpdate(CtrlNetMemUpdateArgs),

  /// Delete a member from the controller network
  MemberDelete(CtrlNetMemDeleteArgs),

  MemberTag(CtrlNetMemTagArgs),
}

type CtrlNetMemTagStatesRef = Rc<RefCell<Option<CtrlNetMemTagStates>>>;

impl Apply for CtrlNetCmds {
  type Context = (Client, String);

  fn apply(self, (client, network_id): Self::Context) {
    const STATE_PATH: &str = "ztcli.json";

    let mut controller_state: CtrlNetStates = 'load_state: {
      if !exists(STATE_PATH).unwrap() {
        break 'load_state CtrlNetStates { ..Default::default() };
      }
      let content = std::fs::read_to_string(STATE_PATH).unwrap();
      serde_json::from_str(&content).unwrap()
    };

    let network_state = controller_state.networks.remove(&network_id).unwrap_or_default();
    let network_state = Rc::new(RefCell::new(Some(network_state)));
    match self {
      Self::Create(args) => {
        eprintln!(
          "Network created successfully: {}",
          client.generate_controller_network(&network_id, &(*args).into())
        );
      }
      Self::Update(args) => {
        eprintln!(
          "Network updated successfully: {}",
          client.set_controller_network(&network_id, &(*args).into())
        );
      }
      Self::Member(args) => {
        if let Some(member_id) = args.member_id {
          eprintln!(
            "Member information: {}",
            client.get_controller_network_member(&network_id, &member_id)
          );
        } else {
          let r = client.get_controller_network_members(&network_id);
          eprintln!("Members information: {}", r.len());
          let state = network_state.borrow();
          let state = state.as_ref().unwrap();
          for (k, v) in r {
            let msg = if let Some(tag) = state.tags.get(&k) {
              format!("{k}: {v} ({tag})")
            } else {
              format!("{k}: {v}")
            };
            eprintln!("  {}", msg);
          }
        }
      }
      Self::MemberUpdate(args) => {
        eprintln!(
          "Member information: {}",
          client.update_controller_network_member(&network_id, &args.member_id.clone(), &args.into())
        );
      }
      Self::MemberDelete(args) => {
        for (flag, id, len) in [("--network-id", network_id.as_str(), 16), ("--member-id", args.member_id.as_str(), 10)]
        {
          if id.len() != len || !id.bytes().all(|ch| ch.is_ascii_hexdigit()) {
            clap::Error::raw(
              clap::error::ErrorKind::InvalidValue,
              format!("{flag} must be a {len}-digit hexadecimal ID"),
            )
            .exit();
          }
        }
        client.delete_controller_network_member(&network_id, &args.member_id);
        eprintln!("Member {} deleted successfully", args.member_id);
      }
      Self::MemberTag(args) => {
        args.apply(network_state.clone());
      }
    }
    let content = {
      let mut state = network_state.borrow_mut();
      controller_state.networks.insert(network_id, state.take().unwrap());
      serde_json::to_string(&controller_state).expect("unable to serialize states")
    };
    std::fs::write(STATE_PATH, content).unwrap();
  }
}

#[derive(Debug, Parser)]
struct CtrlNetParams {
  #[clap(long)]
  /// Creation time of the network
  creation_time: Option<f64>,

  #[clap(long)]
  /// Enable broadcast on the network
  enable_broadcast: Option<bool>,

  #[clap(long)]
  /// ID of the network
  id: Option<String>,

  #[clap(long)]
  /// IP assignment pools for the network
  /// Format: "start-end", e.g., "192.168.1.1-192.168.1.254"
  ip_assignment_pools: Vec<String>,

  #[clap(long)]
  /// MTU (Maximum Transmission Unit) for the network
  mtu: Option<i64>,

  #[clap(long)]
  /// Multicast limit for the network
  multicast_limit: Option<i64>,

  #[clap(long)]
  /// Name of the network
  name: Option<String>,

  #[clap(long)]
  /// Network ID (nwid) for the network
  nwid: Option<String>,

  #[clap(long)]
  /// Object type for the network
  objtype: Option<String>,

  #[clap(long)]
  /// Whether the network is private
  /// If true, the network is private and every member must be explicitly authorized
  /// If false, the network is public and any member can join
  private: Option<bool>,

  #[clap(long)]
  /// Remote trace level for the network
  remote_trace_level: Option<i64>,

  #[clap(long)]
  /// Remote trace target for the network
  remote_trace_target: Option<String>,

  #[clap(long)]
  /// Revision number for the network
  revision: Option<i64>,

  #[clap(long)]
  /// Routes for the network
  /// Format: "target", e.g., "192.168.1.0/24"
  /// or "target,via", e.g., "172.16.0.0/16,192.168.1.2"
  /// 
  /// This field can be specified multiple times to add multiple routes
  /// When routes are specified, the existing routes will be replaced with the new ones, not appended.
  routes: Vec<String>,

  #[clap(long)]
  /// V4 assign mode for the network
  v4_assign_mode: Option<bool>,

  #[clap(long)]
  /// V6 assign mode for the network
  v6_assign_mode_6plane: Option<bool>,

  #[clap(long)]
  /// V6 assign mode for the network using RFC 4193
  v6_assign_mode_rfc4193: Option<bool>,

  #[clap(long)]
  /// V6 assign mode for the network using ZeroTier's own method
  v6_assign_mode_zt: Option<bool>,
}

impl From<CtrlNetParams> for crate::ztapi::types::ControllerNetwork {
  fn from(params: CtrlNetParams) -> Self {
    crate::ztapi::types::ControllerNetwork {
      capabilities: vec![], // FIXME:
      creation_time: params.creation_time,
      enable_broadcast: params.enable_broadcast,
      id: params.id,
      ip_assignment_pools: params
        .ip_assignment_pools
        .into_iter()
        .filter_map(|v| {
          let Some((start, end)) = v.split_once("-") else {
            eprintln!("Invalid IP assignment pool format: {}", v);
            return None;
          };
          Some(crate::ztapi::types::ControllerNetworkIpAssignmentPoolsItem {
            ip_range_end: Some(end.to_string()),
            ip_range_start: Some(start.to_string()),
          })
        })
        .collect(),
      mtu: params.mtu,
      multicast_limit: params.multicast_limit,
      name: params.name,
      nwid: params.nwid,
      objtype: params.objtype,
      private: params.private,
      remote_trace_level: params.remote_trace_level,
      remote_trace_target: params.remote_trace_target,
      revision: params.revision,
      routes: params
        .routes
        .into_iter()
        .map(|v| {
          if let Some((target, via)) = v.split_once(",") {
            crate::ztapi::types::ControllerNetworkRoutesItem {
              target: Some(target.to_string()),
              via: Some(via.to_string()),
            }
          } else {
            crate::ztapi::types::ControllerNetworkRoutesItem {
              target: Some(v),
              via: None,
            }
          }
        })
        .collect(),
      rules: vec![], // FIXME:
      tags: vec![],  // FIXME:
      v4_assign_mode: params.v4_assign_mode.map(|v| {
        if v {
          crate::ztapi::types::ControllerNetworkV4AssignMode { zt: Some(true) }
        } else {
          crate::ztapi::types::ControllerNetworkV4AssignMode { zt: Some(false) }
        }
      }),
      v6_assign_mode: {
        if params.v6_assign_mode_6plane.is_none() &&
          params.v6_assign_mode_rfc4193.is_none() &&
          params.v6_assign_mode_zt.is_none()
        {
          None
        } else {
          Some(crate::ztapi::types::ControllerNetworkV6AssignMode {
            _6plane: params.v6_assign_mode_6plane,
            rfc4193: params.v6_assign_mode_rfc4193,
            zt: params.v6_assign_mode_zt,
          })
        }
      },
    }
  }
}

#[derive(Debug, Parser)]
struct CtrlNetMemArgs {
  #[clap(long, short)]
  /// ID of the member to operate on
  member_id: Option<String>,
}

#[derive(Debug, Parser)]
struct CtrlNetMemUpdateArgs {
  #[clap(long, short)]
  /// ID of the member to operate on
  member_id: String,

  #[clap(long)]
  /// Active bridge status for the member
  active_bridge: Option<bool>,

  #[clap(long)]
  /// Address of the member
  address: Option<String>,

  #[clap(long)]
  /// Whether the member is authorized
  authorized: Option<bool>,

  #[clap(long)]
  /// ID of the member
  id: Option<String>,

  #[clap(long)]
  /// Identity of the member
  identity: Option<String>,

  #[clap(long)]
  /// IP assignments for the member
  ip_assignments: Vec<String>,

  #[clap(long)]
  /// Network ID (nwid) for the member
  nwid: Option<String>,

  #[clap(long)]
  /// Revision number for the member
  revision: Option<i64>,

  #[clap(long)]
  /// Major version of the member
  v_major: Option<i64>,

  #[clap(long)]
  /// Minor version of the member
  v_minor: Option<i64>,

  #[clap(long)]
  /// Protocol version of the member
  v_proto: Option<i64>,

  #[clap(long)]
  /// Revision version of the member
  v_rev: Option<i64>,
}

impl From<CtrlNetMemUpdateArgs> for crate::ztapi::types::ControllerNetworkMember {
  fn from(params: CtrlNetMemUpdateArgs) -> Self {
    crate::ztapi::types::ControllerNetworkMember {
      active_bridge: params.active_bridge,
      address: params.address,
      authorized: params.authorized,
      id: params.id,
      identity: params.identity,
      ip_assignments: params.ip_assignments,
      nwid: params.nwid,
      revision: params.revision,
      v_major: params.v_major,
      v_minor: params.v_minor,
      v_proto: params.v_proto,
      v_rev: params.v_rev,
    }
  }
}

#[derive(Debug, Parser)]
struct CtrlNetMemDeleteArgs {
  #[clap(long, short)]
  /// ID of the member to delete
  member_id: String,
}

#[derive(Debug, Parser)]
struct CtrlNetMemTagArgs {
  #[clap(long, short)]
  /// ID of the member to operate on
  member_id: String,

  #[clap(long, short)]
  tag: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct CtrlNetMemTagStates {
  tags: HashMap<String, String>,
}

impl Apply for CtrlNetMemTagArgs {
  type Context = CtrlNetMemTagStatesRef;

  fn apply(self, ref_state: Self::Context) {
    let mut borrowed_state = ref_state.borrow_mut();
    let network_state = borrowed_state.as_mut().unwrap();
    if let Some(tag) = self.tag {
      if tag.is_empty() {
        network_state.tags.remove(&self.member_id);
        eprintln!("Tag removed for {}", self.member_id);
      } else {
        network_state.tags.insert(self.member_id.clone(), tag.clone());
        eprintln!("Tag set for {}: {}", self.member_id, tag);
      }
    } else if let Some(tag) = network_state.tags.get(&self.member_id) {
      eprintln!("Tag for {}: {}", self.member_id, tag);
    } else {
      eprintln!("No tag found for {}", self.member_id);
    }
  }
}

#[derive(Debug, Parser)]
struct PeerInfoArgs {
  #[clap(long, short)]
  /// ID of the peer to operate on
  peer_id: Option<String>,
}
#[derive(Debug, Parser)]
struct NetArgs {
  #[clap(long, short)]
  /// ID of the network to operate on
  network_id: Option<String>,
}

#[derive(Debug, Parser)]
struct NetLeaveArgs {
  #[clap(long, short)]
  /// ID of the network to operate on
  network_id: String,
}

#[derive(Debug, Parser)]
struct NetJoinArgs {
  #[clap(long, short)]
  /// ID of the network to operate on
  network_id: String,

  #[clap(long)]
  /// Let ZeroTier modify the system's default route
  allow_default: Option<bool>,

  #[clap(long)]
  /// Let ZeroTier modify the system's DNS settings
  allow_dns: Option<bool>,

  #[clap(long)]
  /// Let ZeroTier manage IP addresses and Route assignments that aren't in private ranges (rfc1918)
  allow_global: Option<bool>,

  #[clap(long)]
  /// Let ZeroTier to manage IP addresses and Route assignments.
  allow_managed: Option<bool>,

  #[clap(long)]
  /// Assigned IP addresses for the network
  assigned_addresses: Vec<String>,

  #[clap(long)]
  /// Whether the network is bridged
  bridge: Option<bool>,

  #[clap(long)]
  /// Whether the network broadcasts packets
  broadcast_enabled: Option<bool>,

  #[clap(long)]
  /// ID of the network
  id: Option<String>,

  #[clap(long)]
  /// MAC address for this network's interface
  mac: Option<String>,

  #[clap(long)]
  /// Maximum Transmission Unit (MTU) for the network
  mtu: Option<i64>,

  #[clap(long)]
  multicast_subscriptions: Vec<String>,

  #[clap(long)]
  /// Name of the network
  name: Option<String>,

  #[clap(long)]
  netconf_revision: Option<i64>,

  #[clap(long)]
  port_device_name: Option<String>,

  #[clap(long)]
  port_error: Option<i64>,

  #[clap(long)]
  /// Status of the network
  status: Option<String>,

  #[clap(long)]
  /// Type of the network
  type_: Option<String>,
}

impl From<NetJoinArgs> for crate::ztapi::types::Network {
  fn from(params: NetJoinArgs) -> Self {
    // Convert NetParams to Network
    crate::ztapi::types::Network {
      allow_default: params.allow_default,
      allow_dns: params.allow_dns,
      allow_global: params.allow_global,
      allow_managed: params.allow_managed,
      assigned_addresses: params.assigned_addresses,
      bridge: params.bridge,
      broadcast_enabled: params.broadcast_enabled,
      dns: None, // FIXME:
      id: params.id,
      mac: params.mac,
      mtu: params.mtu,
      multicast_subscriptions: params
        .multicast_subscriptions
        .iter()
        .map(|v| crate::ztapi::types::NetworkSubtype1MulticastSubscriptionsItem {
          adi: None, // FIXME:
          mac: Some(v.clone()),
        })
        .collect::<Vec<_>>(),
      name: params.name,
      netconf_revision: params.netconf_revision,
      port_device_name: params.port_device_name,
      port_error: params.port_error,
      routes: vec![], // FIXME:
      status: params.status,
      type_: params.type_,
    }
  }
}
