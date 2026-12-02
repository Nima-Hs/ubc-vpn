#!/usr/bin/env bash
# Scratch: breaks one rule at a time and requires a test to fail.
set -uo pipefail
L=crates/platform/src/linux
bad=0
build() {
  cargo test --locked -p ubc-vpn-platform --features dev-mode --no-run --message-format=json > build.json 2> build.err || return 1
  TESTS=$(jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable) | .executable' build.json)
}
run() {
  timeout -k 5 400 sudo env UBC_VPN_REQUIRE_ROOT=1 "$TESTS" os::full_tunnel os::dns os::netlink ipv6_changes --nocapture > out.log 2>&1
}
m() {
  local id=$1 file=$L/$2 change=$3 status=0
  perl -0pi -e "BEGIN{\$n=0} \$n=$change; END{exit(\$n==1?0:9)}" "$file" || { echo "BROKEN $id: does not apply"; bad=1; git checkout -q -- "$file"; return; }
  if ! build; then echo "UNVIABLE $id"; grep -m3 '^error' build.err; jq -r 'select(.reason=="compiler-message")|.message.rendered' build.json | grep -m3 -A4 '^error'; bad=1
  else
    run || status=$?
    if [ "$status" = 101 ]; then echo "CAUGHT $id: $(grep -oE '^test os::[a-z_:0-9]+ \.\.\. FAILED' out.log | sort -u | sed 's/test os:://; s/ \.\.\. FAILED//' | paste -sd' ')"
    else echo "MISSED $id (status $status)"; bad=1; tail -5 out.log; fi
  fi
  git checkout -q -- "$file"
}
build && run || { echo "the tests fail without a mutation"; tail -60 out.log; exit 1; }
echo "BASELINE passes"
F=full_tunnel.rs
m no-block $F 's/            add_block\(half\)\?;\n//'
m block-behind-the-half $F 's/BLOCK_METRIC: u32 = 1;/BLOCK_METRIC: u32 = 2000;/'
m refuse-after-adding $F 's/let ipv6 = ipv6\(tunnel\)\?;(.*?\n    \}\n)(    if ipv6 ==)/let ipv6 = ipv6(tunnel);$1    let ipv6 = ipv6?;\n$2/s'
m no-v6-half $F 's/            routes::add\(half, tunnel\.index, None\)\?;\n            add_block/            add_block/'
m leak-path-ignored $F 's/true => Err\(Error::Unsupported\)/true => Ok(Ipv6Block::NothingToBlock)/'
m block-left-when-tunnel-gone $F 's/Err\(Error::NotFound\) => None,\n        Err\(error\) => return Err\(error\),\n    \};\n    let mut halves/Err(Error::NotFound) => return Ok(()),\n        Err(error) => return Err(error),\n    };\n    let mut halves/'
m rules-ignored $F 's/!own_tables\.contains\(&table\) && rules/false \&\& !own_tables.contains(\&table) \&\& rules/'
m refusal-without-a-half $F 's/match running && half/match running | half/'
m refusal-on-a-dead-tunnel $F 's/match running && half/match half/'
m anyones-refusal $F 's/winners\.iter\(\)\.all\(\|route\| blocks\(route\)\)/winners.iter().all(|route| route.kind == RTN_UNREACHABLE)/'
m ties-taken-as-yes $F 's/Verified::Yes if !off\.is_empty\(\) => Verified::Unknown,\n//'
m ties-taken-as-no $F 's/Verified::No if !on\.is_empty\(\) => Verified::Unknown,\n//'
m own-block-counts-as-elsewhere routes.rs 's/ && !full_tunnel::blocks\(route\)//'
D=dns.rs
m set-over-another $D 's/if self\.taken_by_others\(\)\? \{/if false {/'
m matches-beside-another $D 's/Ok\(true\) => Verified::No,\n            Err\(_\) => Verified::Unknown,\n        \}\n    \}\n\n    fn foreign/Ok(true) => Verified::Yes,\n            Err(_) => Verified::Unknown,\n        }\n    }\n\n    fn foreign/'
m other-resolvers $D 's/if state\.has_dns\(\) && servers != as_servers\(resolvers\)/if false \&\& servers != as_servers(resolvers)/'
m catch-all-lost-on-a-change $D 's/let all = resolved::link_state\(device\.index\)\?\.takes_all\(\);/let all = false;/'
m clear-takes-split-dns $D 's/if names\.is_empty\(\) \{/if true {/'
m any-of-two-tunnels $D 's/\(Some\(only\), None\) => Ok\(only\)/(Some(only), _) => Ok(only)/'
m unusable-resolved $D 's/if !resolved::usable\(\)\? \{\n            return Err\(Error::Unsupported\);\n        \}\n        let \(link, state\)/let (link, state)/'
R=resolved.rs
m systems-own-ignored $R 's/name == ROOT && !except/name == ROOT \&\& *link != 0 \&\& !except/'
m default-route-unchecked $R 's/            && self\.default_route == self\.takes_all\(\)\n//'
m default-route-not-set $R 's/true => default_route\(true\),/true => Ok(()),/'
m no-root-domain $R 's/args\.extend\(\[ROOT\.to_string\(\), "true"/args.extend(["other.example".to_string(), "true"/'
m events-off events.rs 's/(fn reports_ipv6_changes\(&self\) -> bool \{\n        )true/$1false/'
m ipv6-always-on netlink.rs 's/DEVCONF_DISABLE_IPV6 \* 4\)\? == 0\)/DEVCONF_DISABLE_IPV6 * 4)? < 9)/'
exit $bad
