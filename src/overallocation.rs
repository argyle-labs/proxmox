use plugin_toolkit::contract::diagnostics::FindingKind;

use crate::GuestKind;
use crate::endpoints::for_each_enabled_endpoint;
use crate::responses::{ClusterResource, ResourceType, cluster_resources};
use plugin_toolkit::contract::diagnostics::{Finding, Severity};
use std::collections::HashMap;

pub const VCPU_RATIO_INFO: f64 = 4.0;

#[derive(Debug, Clone, PartialEq)]
pub struct NodeCapacity {
    pub node: String,
    pub phys_mem_bytes: u64,
    pub phys_cpus: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GuestAlloc {
    pub name: String,
    pub kind: GuestKind,
    pub mem_bytes: u64,
    pub vcpus: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Commitment {
    pub node: String,
    pub phys_mem_bytes: u64,
    pub phys_cpus: f64,
    pub reserved_mem_bytes: u64,
    pub capped_mem_bytes: u64,
    pub vcpus_committed: f64,
    pub guest_count: usize,
}

impl Commitment {
    pub fn vcpu_ratio(&self) -> f64 {
        if self.phys_cpus <= 0.0 {
            return 0.0;
        }
        self.vcpus_committed / self.phys_cpus
    }
}

pub fn assess(node: &NodeCapacity, guests: &[GuestAlloc]) -> Commitment {
    let mut c = Commitment {
        node: node.node.clone(),
        phys_mem_bytes: node.phys_mem_bytes,
        phys_cpus: node.phys_cpus,
        reserved_mem_bytes: 0,
        capped_mem_bytes: 0,
        vcpus_committed: 0.0,
        guest_count: guests.len(),
    };
    for g in guests {
        match g.kind {
            GuestKind::Qemu => {
                c.reserved_mem_bytes = c.reserved_mem_bytes.saturating_add(g.mem_bytes)
            }
            GuestKind::Lxc => c.capped_mem_bytes = c.capped_mem_bytes.saturating_add(g.mem_bytes),
        }
        c.vcpus_committed += g.vcpus;
    }
    c
}

pub fn findings_for(c: &Commitment) -> Vec<Finding> {
    let mut out = Vec::new();
    if c.phys_mem_bytes == 0 {
        return out; // node capacity unknown — say nothing rather than guess.
    }
    if c.vcpu_ratio() > VCPU_RATIO_INFO {
        out.push(finding_vcpu(c));
    }
    out
}

fn finding_vcpu(c: &Commitment) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("capacity-vcpu::{}", c.node),
        severity: Severity::Info,
        cause: format!(
            "PVE node '{}' has {:.1}x more vCPUs committed than physical cores",
            c.node,
            c.vcpu_ratio()
        ),
        detail: format!(
            "Node '{}' commits {:.0} vCPUs across {} running guests on {:.0} physical cores \
             ({:.1}x). Some CPU over-subscription is correct — cores time-slice, and most guests \
             idle — so this is a nudge rather than a fault. At this ratio, though, guests will \
             contend for runtime under concurrent load, which shows up as latency and stalled \
             builds rather than as an outright failure. Worth checking that no single guest is \
             sized far beyond what it uses.",
            c.node,
            c.vcpus_committed,
            c.guest_count,
            c.phys_cpus,
            c.vcpu_ratio()
        ),
        remediation: Vec::new(),
    }
}

pub async fn diagnose_overallocation() -> Vec<Finding> {
    for_each_enabled_endpoint("diagnostics.capacity", |cfg, _ep| async move {
        let items = cluster_resources(&cfg.endpoint, None)?;

        let (nodes, by_node) = partition_resources(items);
        Ok(nodes
            .iter()
            .flat_map(|n| {
                let guests = by_node.get(&n.node).map(Vec::as_slice).unwrap_or(&[]);
                findings_for(&assess(n, guests))
            })
            .collect())
    })
    .await
}

fn partition_resources(
    items: Vec<ClusterResource>,
) -> (Vec<NodeCapacity>, HashMap<String, Vec<GuestAlloc>>) {
    use ResourceType as Kind;

    let mut nodes = Vec::new();
    let mut by_node: HashMap<String, Vec<GuestAlloc>> = HashMap::new();

    for item in items {
        let kind = match item.type_ {
            Kind::Node => {
                if let Some(name) = item.node.clone() {
                    nodes.push(NodeCapacity {
                        node: name,
                        phys_mem_bytes: item.maxmem.unwrap_or(0).max(0) as u64,
                        phys_cpus: item.maxcpu.unwrap_or(0.0),
                    });
                }
                continue;
            }
            Kind::Qemu => GuestKind::Qemu,
            Kind::Lxc => GuestKind::Lxc,
            _ => continue,
        };
        if item.template.unwrap_or(false) || item.status.as_deref() != Some("running") {
            continue;
        }
        let Some(node) = item.node.clone() else {
            continue;
        };
        by_node.entry(node).or_default().push(GuestAlloc {
            name: item
                .name
                .clone()
                .or_else(|| item.vmid.map(|v| format!("vmid-{v}")))
                .unwrap_or_else(|| item.id.clone()),
            kind,
            mem_bytes: item.maxmem.unwrap_or(0).max(0) as u64,
            vcpus: item.maxcpu.unwrap_or(0.0),
        });
    }

    (nodes, by_node)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vm(name: &str, gib_mem: f64, vcpus: f64) -> GuestAlloc {
        GuestAlloc {
            name: name.to_string(),
            kind: GuestKind::Qemu,
            mem_bytes: (gib_mem * 1024.0 * 1024.0 * 1024.0) as u64,
            vcpus,
        }
    }

    fn ct(name: &str, gib_mem: f64, vcpus: f64) -> GuestAlloc {
        GuestAlloc {
            name: name.to_string(),
            kind: GuestKind::Lxc,
            mem_bytes: (gib_mem * 1024.0 * 1024.0 * 1024.0) as u64,
            vcpus,
        }
    }

    fn node(name: &str, gib_mem: f64, cpus: f64) -> NodeCapacity {
        NodeCapacity {
            node: name.to_string(),
            phys_mem_bytes: (gib_mem * 1024.0 * 1024.0 * 1024.0) as u64,
            phys_cpus: cpus,
        }
    }

    #[test]
    fn mild_vcpu_oversubscription_is_not_a_finding() {
        let n = node("thor", 64.0, 20.0);
        let guests = vec![vm("a", 4.0, 12.0), ct("b", 4.0, 12.0)];
        let c = assess(&n, &guests);

        assert!(c.vcpu_ratio() > 1.0, "sanity: this is over-subscribed");
        assert!(
            findings_for(&c).is_empty(),
            "1.2x vCPU with memory headroom must be silent"
        );
    }

    #[test]
    fn steep_vcpu_oversubscription_is_info_only() {
        let n = node("small", 64.0, 4.0);
        let guests = vec![ct("busy", 2.0, 40.0)];
        let c = assess(&n, &guests);

        let f = findings_for(&c);
        assert_eq!(f.len(), 1);
        assert_eq!(
            f[0].severity,
            Severity::Info,
            "CPU time-slices — never Warn"
        );
        assert_eq!(f[0].subject, "capacity-vcpu::small");
    }

    #[test]
    fn a_healthy_node_produces_nothing() {
        let n = node("frigg", 62.6, 16.0);
        let c = assess(&n, &[vm("a", 12.0, 4.0), ct("b", 8.0, 4.0)]);
        assert!(findings_for(&c).is_empty());
    }
}
