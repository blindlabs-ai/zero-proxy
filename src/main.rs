#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use zero_proxy::{CliAction, ProxyConfig, ProxyServer, TlsMinVersion};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cfg = match ProxyConfig::from_args(args) {
        Ok(CliAction::Help) => {
            print!("{}", ProxyConfig::usage());
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Run(cfg)) => *cfg,
        Err(err) => {
            eprintln!("error: {}\n\n{}", err, ProxyConfig::usage());
            return ExitCode::FAILURE;
        }
    };

    let server = match ProxyServer::bind(cfg.clone()) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to bind {}: {}", cfg.listen, err);
            return ExitCode::FAILURE;
        }
    };
    server.enable_signal_handling();

    let mode = if cfg.tls_enabled() {
        match cfg.tls_min_version {
            TlsMinVersion::Tls13 => "TLS 1.3",
            TlsMinVersion::Tls12 => "TLS 1.2+/1.3",
        }
    } else {
        "HTTP/1.1"
    };
    eprintln!(
        "zero-proxy listening on {} [{}] ({} routes, {} static, {} static_dir, {} redirects, {} path_redirects, max_body={}B, rps={}, burst={}, max_conns_per_ip={}, drain={}ms)",
        server.local_addr(),
        mode,
        cfg.routes.len(),
        cfg.static_routes.len(),
        cfg.static_dirs.len(),
        cfg.redirects.len(),
        cfg.path_redirects.len(),
        cfg.max_body_bytes,
        cfg.rate_limit_rps,
        cfg.rate_limit_burst,
        cfg.max_conns_per_ip,
        cfg.drain_timeout_ms
    );
    if cfg.tls_enabled() || cfg.tls_require_pqc {
        eprintln!(
            "  tls_require_pqc={}, pqc_groups_active={}, openssl_pqc_supported={}",
            cfg.tls_require_pqc,
            server.pqc_groups_active(),
            zero_proxy::tls::pqc_tls_groups_supported()
        );
    }
    if let Some(http_addr) = server.http_local_addr() {
        eprintln!("  http acme+redirect listener on {}", http_addr);
    }
    if let Some(admin_addr) = server.admin_local_addr() {
        eprintln!("  admin /healthz /readyz /metrics listener on {}", admin_addr);
    }
    if cfg.oblivious_shaper_hz > 0.0 {
        eprintln!(
            "  oblivious_shaper: path={}, hz={}, frame_bytes={}, cover_cap={}, queue_cap={}, poisson_jitter={}",
            cfg.oblivious_shaper_path,
            cfg.oblivious_shaper_hz,
            cfg.oblivious_shaper_frame_bytes,
            cfg.oblivious_cover_cap,
            cfg.oblivious_queue_cap,
            cfg.oblivious_poisson_jitter
        );
    }
    eprintln!(
        "  lb_strategy={}, connect={}ms, ttfb={}ms, stream_idle={}ms, max_req={}ms, keepalive={}ms/{}reqs",
        cfg.lb_strategy.as_str(),
        cfg.upstream_connect_timeout_ms,
        cfg.upstream_timeout_ms,
        cfg.stream_idle_timeout_ms,
        cfg.max_request_duration_ms,
        cfg.keepalive_idle_ms,
        cfg.keepalive_max_requests
    );
    for route in &cfg.routes {
        let kind = if route.strip_prefix {
            "route"
        } else {
            "route_preserve"
        };
        let pool_desc: Vec<String> = route
            .upstreams
            .iter()
            .map(|(addr, w)| {
                if *w == 1 {
                    addr.to_string()
                } else {
                    format!("{}@{}", addr, w)
                }
            })
            .collect();
        let target_str = if pool_desc.is_empty() {
            route.upstream.to_string()
        } else {
            pool_desc.join(",")
        };
        if let Some(ref host) = route.host {
            eprintln!("  {} {} {} -> {}", kind, host, route.prefix, target_str);
        } else {
            eprintln!("  {} {} -> {}", kind, route.prefix, target_str);
        }
    }
    for (idx, udp_route) in cfg.udp_routes.iter().enumerate() {
        let bound_addr = server
            .udp_local_addrs()
            .get(idx)
            .copied()
            .unwrap_or(udp_route.listen);
        let pool_desc: Vec<String> = udp_route
            .upstreams
            .iter()
            .map(|(addr, w)| {
                if *w == 1 {
                    addr.to_string()
                } else {
                    format!("{}@{}", addr, w)
                }
            })
            .collect();
        eprintln!("  udp_route {} -> {}", bound_addr, pool_desc.join(","));
    }
    for st in &cfg.static_routes {
        if let Some(ref host) = st.host {
            eprintln!("  static {} {} -> {}", host, st.path, st.file_path.display());
        } else {
            eprintln!("  static {} -> {}", st.path, st.file_path.display());
        }
    }
    for sd in &cfg.static_dirs {
        if let Some(ref host) = sd.host {
            eprintln!(
                "  static_dir {} {} -> {}",
                host,
                sd.url_prefix,
                sd.fs_dir.display()
            );
        } else {
            eprintln!("  static_dir {} -> {}", sd.url_prefix, sd.fs_dir.display());
        }
    }
    for redir in &cfg.redirects {
        eprintln!("  redirect {} -> {}", redir.host, redir.target_base);
    }
    for predir in &cfg.path_redirects {
        if let Some(ref host) = predir.host {
            eprintln!("  path_redirect {} {} -> {}", host, predir.from, predir.to);
        } else {
            eprintln!("  path_redirect {} -> {}", predir.from, predir.to);
        }
    }
    if let Some(ref dir) = cfg.include_dir {
        eprintln!("  include_dir: {}", dir.display());
    }
    for hrl in &cfg.host_rate_limits {
        eprintln!("  host_rps {}={}:{}", hrl.host, hrl.rps, hrl.burst);
    }
    if !cfg.acme_domains.is_empty() {
        eprintln!(
            "  acme domains: {} (dir={}, renew={}d, leaf_curve=P-384, profile={})",
            cfg.acme_domains.join(", "),
            cfg.acme_directory,
            cfg.acme_renew_days,
            cfg.acme_profile.as_deref().unwrap_or("default")
        );
    }

    if let Err(err) = server.run() {
        eprintln!("error: proxy exited: {}", err);
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
