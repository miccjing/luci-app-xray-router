//! Owns local-delivery policy rules and routes installed through rtnetlink.
use futures_util::TryStreamExt;
use rtnetlink::{
    packet_route::{
        route::{RouteAttribute, RouteMessage, RouteScope, RouteType},
        rule::{RuleAction, RuleAttribute, RuleMessage},
    },
    Handle, IpVersion, RouteMessageBuilder,
};
use std::net::{Ipv4Addr, Ipv6Addr};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
pub struct PolicySpec {
    pub mark: u32,
    pub mask: u32,
    pub table: u32,
    pub priority: u32,
}

#[derive(Default)]
pub struct OwnedPolicy {
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
}

impl OwnedPolicy {
    async fn check(handle: &Handle, spec: PolicySpec) -> Result<()> {
        if spec.mark == 0 || spec.mark & !spec.mask != 0 || spec.table < 256 || spec.priority == 0 {
            return Err("invalid local-delivery policy specification".into());
        }
        for version in [IpVersion::V4, IpVersion::V6] {
            let mut rules = handle.rule().get(version).execute();
            while let Some(rule) = rules.try_next().await? {
                let mut mark = None;
                let mut mask = u32::MAX;
                let mut table = u32::from(rule.header.table);
                for attribute in rule.attributes {
                    match attribute {
                        RuleAttribute::Priority(priority) if priority == spec.priority => {
                            return Err("policy rule priority already in use".into())
                        }
                        RuleAttribute::FwMark(value) => mark = Some(value),
                        RuleAttribute::FwMask(value) => mask = value,
                        RuleAttribute::Table(value) => table = value,
                        _ => {}
                    }
                }
                if table == spec.table {
                    return Err("policy routing table already referenced".into());
                }
                if mark.is_some_and(|mark| (mark ^ spec.mark) & (mask & spec.mask) == 0) {
                    return Err("policy fwmark overlaps an existing rule".into());
                }
            }
        }
        let queries = [
            RouteMessageBuilder::<Ipv4Addr>::new().build(),
            RouteMessageBuilder::<Ipv6Addr>::new().build(),
        ];
        for query in queries {
            let mut routes = handle.route().get(query).execute();
            while let Some(route) = routes.try_next().await? {
                if u32::from(route.header.table) == spec.table ||
                    route.attributes.iter().any(|attribute| matches!(attribute, RouteAttribute::Table(id) if *id == spec.table))
                {
                    return Err("policy routing table is not empty".into());
                }
            }
        }
        Ok(())
    }

    pub async fn install(&mut self, handle: &Handle, spec: PolicySpec) -> Result<()> {
        if !self.routes.is_empty() || !self.rules.is_empty() {
            return Err("release existing policy before reinstalling".into());
        }
        Self::check(handle, spec).await?;
        let lo = handle
            .link()
            .get()
            .match_name("lo".to_owned())
            .execute()
            .try_next()
            .await?
            .ok_or("loopback interface missing")?
            .header
            .index;
        let routes = [
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .output_interface(lo)
                .table_id(spec.table)
                .kind(RouteType::Local)
                .scope(RouteScope::Host)
                .build(),
            RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
                .output_interface(lo)
                .table_id(spec.table)
                .kind(RouteType::Local)
                .build(),
        ];
        for route in routes {
            handle.route().add(route.clone()).execute().await?;
            self.routes.push(route);
        }
        for version in [IpVersion::V4, IpVersion::V6] {
            let mut request = handle
                .rule()
                .add()
                .table_id(spec.table)
                .action(RuleAction::ToTable)
                .priority(spec.priority)
                .fw_mark(spec.mark);
            request
                .message_mut()
                .attributes
                .push(RuleAttribute::FwMask(spec.mask));
            let rule;
            match version {
                IpVersion::V4 => {
                    let mut request = request.v4();
                    rule = request.message_mut().clone();
                    request.execute().await?;
                }
                IpVersion::V6 => {
                    let mut request = request.v6();
                    rule = request.message_mut().clone();
                    request.execute().await?;
                }
            }
            self.rules.push(rule);
        }
        Ok(())
    }

    pub async fn release(self, handle: &Handle) -> Result<()> {
        let mut failure = None;
        for rule in self.rules.into_iter().rev() {
            if let Err(error) = handle.rule().del(rule).execute().await {
                failure = Some(error);
            }
        }
        for route in self.routes.into_iter().rev() {
            if let Err(error) = handle.route().del(route).execute().await {
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            return Err(error.into());
        }
        Ok(())
    }
}

pub struct ActivePolicy<'a> {
    runtime: &'a tokio::runtime::Runtime,
    handle: Handle,
    policy: OwnedPolicy,
}

impl<'a> ActivePolicy<'a> {
    pub fn install(runtime: &'a tokio::runtime::Runtime) -> Result<Self> {
        runtime.block_on(async {
            let (connection, handle, _) = rtnetlink::new_connection()?;
            tokio::spawn(connection);
            let mut policy = OwnedPolicy::default();
            if let Err(error) = policy.install(&handle, PolicySpec {
                mark:0x2000_0000, mask:0x2000_0000, table:15481, priority:15481,
            }).await {
                let _ = policy.release(&handle).await;
                return Err(error);
            }
            Ok(Self { runtime, handle, policy })
        })
    }
}

impl Drop for ActivePolicy<'_> {
    fn drop(&mut self) {
        let policy = std::mem::take(&mut self.policy);
        if let Err(error) = self.runtime.block_on(policy.release(&self.handle)) {
            eprintln!("exray: policy cleanup failed: {error}");
        }
    }
}
