//! Building the next state-ledger entry for a reconciled server.

use crate::model::{
    ClientId, ServerSpec, Transport, client_projected_shared_fp, ext_fp, manifest_shared_fp,
};
use crate::secrets::extract_placeholders;
use crate::state::{PeerServerState, ServerState};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn compute_server_state(
    spec: &ServerSpec,
    present_clients: &BTreeSet<ClientId>,
    prev_peers: Option<&BTreeMap<ClientId, PeerServerState>>,
) -> ServerState {
    let mut manifest_ext_fps = BTreeMap::new();
    for (&cid, map) in &spec.ext {
        if !map.is_empty() {
            manifest_ext_fps.insert(cid, ext_fp(map, cid));
        }
    }

    let mut peer_fps = BTreeMap::new();
    // Preserve last known state for absent clients so we don't lose history while uninstalled,
    // and compute exact current expected state for every present client.
    if let Some(prev) = prev_peers {
        for (&cid, ps) in prev {
            if !present_clients.contains(&cid) {
                peer_fps.insert(cid, ps.clone());
            }
        }
    }

    for &cid in present_clients {
        let expected_present = cid.should_materialize(spec);
        if expected_present {
            let ext_map = spec.ext_for(cid);
            peer_fps.insert(
                cid,
                PeerServerState {
                    expected_present: true,
                    shared_fp: Some(client_projected_shared_fp(&spec.transport, cid)),
                    ext_fp: Some(ext_fp(&ext_map, cid)),
                    enabled: if cid.supports_native_disable() {
                        Some(spec.enabled)
                    } else {
                        None
                    },
                },
            );
        } else {
            peer_fps.insert(
                cid,
                PeerServerState {
                    expected_present: false,
                    shared_fp: None,
                    ext_fp: None,
                    enabled: None,
                },
            );
        }
    }

    let mut field_templates = BTreeMap::new();
    match &spec.transport {
        Transport::Stdio { env, .. } => {
            for (k, v) in env {
                if !extract_placeholders(v).is_empty() {
                    field_templates.insert(format!("env:{k}"), v.clone());
                }
            }
        }
        Transport::Remote { headers, .. } => {
            for (k, v) in headers {
                if !extract_placeholders(v).is_empty() {
                    field_templates.insert(format!("header:{k}"), v.clone());
                }
            }
        }
    }

    ServerState {
        clients: spec.clients.clone(),
        enabled: spec.enabled,
        manifest_fp: manifest_shared_fp(&spec.transport),
        manifest_ext_fps,
        peer_fps,
        field_templates,
    }
}
