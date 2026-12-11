#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use daachorse::DoubleArrayAhoCorasick;
use ip_network_table::IpNetworkTable;
use std::net::Ipv4Addr;

#[no_mangle]
pub extern "C" fn dsvpn_probe_ping() -> i32 {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => return -1,
    };

    rt.block_on(async {
        let patterns = vec!["cn", "apple"];
        let Ok(ac) = DoubleArrayAhoCorasick::new(patterns) else {
            return -2;
        };
        let mut table: IpNetworkTable<u8> = IpNetworkTable::new();
        let _ = table.insert(ip_network_table::IpNetwork::V4(
            ip_network_table::Ipv4Network::new(Ipv4Addr::new(223, 5, 5, 0), 24)
                .unwrap_or_else(|_| unreachable!()),
        ), 1);

        let _stack = netstack_lwip::NetStack::new();
        let count = ac.find_iter("api.apple.com").count();
        if count > 0 { 0 } else { -3 }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_smoke_test() {
        assert_eq!(dsvpn_probe_ping(), 0);
    }
}
