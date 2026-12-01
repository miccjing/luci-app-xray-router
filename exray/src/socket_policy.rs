use futures_util::TryStreamExt;
use rtnetlink::{packet_route::{route::{RouteMessage, RouteScope, RouteType}, rule::{RuleAction, RuleAttribute, RuleMessage}}, Handle, RouteMessageBuilder};
use std::net::{Ipv4Addr, Ipv6Addr};

const MARK: u32 = 0x2000_0000;
const TABLE: u32 = 15481;
const PRIORITY: u32 = 15481;

#[derive(Default)]
pub struct OwnedPolicy {
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
}

impl OwnedPolicy {
    pub async fn install(&mut self, handle: &Handle) -> Result<(), Box<dyn std::error::Error>> {
        let lo = handle.link().get().match_name("lo".to_owned()).execute()
            .try_next().await?.ok_or("loopback interface missing")?.header.index;
        let routes = [
            RouteMessageBuilder::<Ipv4Addr>::new().destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .output_interface(lo).table_id(TABLE).kind(RouteType::Local).scope(RouteScope::Host).build(),
            RouteMessageBuilder::<Ipv6Addr>::new().destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
                .output_interface(lo).table_id(TABLE).kind(RouteType::Local).build(),
        ];
        for route in routes {
            handle.route().add(route.clone()).execute().await?;
            self.routes.push(route);
        }
        let mut v4 = handle.rule().add().v4().table_id(TABLE).priority(PRIORITY).fw_mark(MARK);
        v4.message_mut().header.action = RuleAction::ToTable;

        v4.message_mut().attributes.push(RuleAttribute::FwMask(MARK));
        let rule = v4.message_mut().clone();
        v4.execute().await?;
        self.rules.push(rule);

        let mut v6 = handle.rule().add().v6().table_id(TABLE).priority(PRIORITY).fw_mark(MARK);
        v6.message_mut().header.action = RuleAction::ToTable;
        v6.message_mut().attributes.push(RuleAttribute::FwMask(MARK));
        let rule = v6.message_mut().clone();
        v6.execute().await?;
        self.rules.push(rule);
        Ok(())
    }

    pub async fn release(self, handle: &Handle) -> Result<(), Box<dyn std::error::Error>> {
        let mut failure = None;
        for rule in self.rules.into_iter().rev() {
            if let Err(error) = handle.rule().del(rule).execute().await { failure = Some(error); }
        }
        for route in self.routes.into_iter().rev() {
            if let Err(error) = handle.route().del(route).execute().await { failure = Some(error); }
        }
        if let Some(error) = failure { return Err(error.into()); }
        Ok(())
    }
}


pub struct SocketRoutes {
    policy: Option<OwnedPolicy>,
    handle: Handle,
    runtime: tokio::runtime::Handle,
}

impl SocketRoutes {
    pub fn install(runtime: &tokio::runtime::Runtime) -> crate::Result<Self> {
        let (connection, handle, _) = {
            let _guard = runtime.enter();
            rtnetlink::new_connection()?
        };
        runtime.spawn(connection);
        let mut routes = Self {
            policy: Some(OwnedPolicy::default()),
            handle,
            runtime: runtime.handle().clone(),
        };
        routes.runtime.block_on(routes.policy.as_mut().unwrap().install(&routes.handle))?;
        Ok(routes)
    }
}

impl Drop for SocketRoutes {
    fn drop(&mut self) {
        if let Some(policy) = self.policy.take() {
            if let Err(error) = self.runtime.block_on(policy.release(&self.handle)) {
                eprintln!("could not release transparent socket routes: {error}");
            }
        }
    }
}
