//! 线 2:四条路由与回落判定(规格 §6.2、§6.3)。纯函数:不碰 I/O、不打日志,便于单测。

/// 路由。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    RemoteFirst,
    RemoteOnly,
    LocalFirst,
    LocalOnly,
}

impl Route {
    pub fn parse(s: &str) -> Option<Route> {
        match s.trim() {
            "remote-first" => Some(Route::RemoteFirst),
            "remote-only" => Some(Route::RemoteOnly),
            "local-first" => Some(Route::LocalFirst),
            "local-only" => Some(Route::LocalOnly),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Route::RemoteFirst => "remote-first",
            Route::RemoteOnly => "remote-only",
            Route::LocalFirst => "local-first",
            Route::LocalOnly => "local-only",
        }
    }

    /// 没写 RONGOS_LLM_ROUTE 时的兼容规则(规格 §6.7):配了本地就是 remote-first,否则 remote-only。
    pub fn compat(local_configured: bool) -> Route {
        if local_configured {
            Route::RemoteFirst
        } else {
            Route::RemoteOnly
        }
    }
}

/// 一次调用实际打到的上游。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    Remote,
    Local,
}

impl Upstream {
    pub fn as_str(&self) -> &'static str {
        match self {
            Upstream::Remote => "remote",
            Upstream::Local => "local",
        }
    }
}

/// 失败分类:只有 Eligible 能换边(规格 §6.2)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Auth,
    Request,
    Eligible,
}

/// 错误串 → 分类。`http <code>`:401/403 鉴权,5xx 可回落,其余 4xx 请求错误;
/// 熔断器打开可回落;`响应…` 是请求/解析错误;其余(连不上、超时、连接被重置)可回落。
pub fn classify(err: &str) -> Failure {
    if let Some(rest) = err.strip_prefix("http ") {
        if let Ok(code) = rest.trim().parse::<u16>() {
            return match code {
                401 | 403 => Failure::Auth,
                500..=599 => Failure::Eligible,
                _ => Failure::Request,
            };
        }
    }
    if err == "circuit open" {
        return Failure::Eligible;
    }
    if err.starts_with("响应") {
        return Failure::Request;
    }
    Failure::Eligible
}

/// 两边各自是否可用。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sides {
    pub remote: bool,
    pub local: bool,
}

/// 先试哪一边。路由点名的那一边不可用时,*-first 退到另一边;都没有就返回原因。
pub fn first_attempt(route: Route, sides: Sides) -> Result<Upstream, &'static str> {
    match route {
        Route::RemoteOnly => {
            if sides.remote {
                Ok(Upstream::Remote)
            } else {
                Err("远端未配置")
            }
        }
        Route::LocalOnly => {
            if sides.local {
                Ok(Upstream::Local)
            } else {
                Err("本地未配置")
            }
        }
        Route::RemoteFirst => {
            if sides.remote {
                Ok(Upstream::Remote)
            } else if sides.local {
                Ok(Upstream::Local)
            } else {
                Err("远端未配置,本地也未配置")
            }
        }
        Route::LocalFirst => {
            if sides.local {
                Ok(Upstream::Local)
            } else if sides.remote {
                Ok(Upstream::Remote)
            } else {
                Err("本地未配置,远端也未配置")
            }
        }
    }
}

/// 失败后能不能换到另一边:只有 Eligible 失败、还没给调用方发出任何内容、路由是 *-first、且另一边已配置。
pub fn second_attempt(route: Route, sides: Sides, first: Upstream, failure: Failure, nothing_sent: bool) -> Option<Upstream> {
    if failure != Failure::Eligible || !nothing_sent {
        return None;
    }
    let (other, allowed, configured) = match (route, first) {
        (Route::RemoteFirst, Upstream::Remote) => (Upstream::Local, true, sides.local),
        (Route::LocalFirst, Upstream::Local) => (Upstream::Remote, true, sides.remote),
        _ => (Upstream::Remote, false, false),
    };
    if allowed && configured {
        Some(other)
    } else {
        None
    }
}

/// 一次调用的出参:实际用到的上游与是否发生过换边。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallMeta {
    pub upstream: Option<Upstream>,
    pub fell_back: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH: Sides = Sides { remote: true, local: true };
    const REMOTE: Sides = Sides { remote: true, local: false };
    const LOCAL: Sides = Sides { remote: false, local: true };
    const NONE: Sides = Sides { remote: false, local: false };

    #[test]
    fn parses_and_prints_the_four_route_names() {
        for (name, r) in [
            ("remote-first", Route::RemoteFirst),
            ("remote-only", Route::RemoteOnly),
            ("local-first", Route::LocalFirst),
            ("local-only", Route::LocalOnly),
        ] {
            assert_eq!(Route::parse(name), Some(r));
            assert_eq!(r.as_str(), name);
        }
        assert_eq!(Route::parse(" local-only "), Some(Route::LocalOnly));
        assert_eq!(Route::parse("Local-Only"), None);
        assert_eq!(Route::parse(""), None);
        assert_eq!(Route::compat(true), Route::RemoteFirst);
        assert_eq!(Route::compat(false), Route::RemoteOnly);
    }

    #[test]
    fn classifies_failures_by_the_spec_table() {
        for e in ["http 401", "http 403"] {
            assert_eq!(classify(e), Failure::Auth, "{e}");
        }
        for e in ["http 400", "http 404", "http 422", "http 429", "响应非 JSON: x", "响应缺 usage.input_tokens"] {
            assert_eq!(classify(e), Failure::Request, "{e}");
        }
        for e in ["http 500", "http 502", "http 503", "http 599", "circuit open", "connection refused", "timeout", "connection reset"] {
            assert_eq!(classify(e), Failure::Eligible, "{e}");
        }
        assert_eq!(classify("http abc"), Failure::Eligible);
    }

    #[test]
    fn first_attempt_follows_the_matrix() {
        assert_eq!(first_attempt(Route::RemoteOnly, BOTH), Ok(Upstream::Remote));
        assert_eq!(first_attempt(Route::RemoteOnly, LOCAL), Err("远端未配置"));
        assert_eq!(first_attempt(Route::LocalOnly, BOTH), Ok(Upstream::Local));
        assert_eq!(first_attempt(Route::LocalOnly, REMOTE), Err("本地未配置"));
        assert_eq!(first_attempt(Route::RemoteFirst, BOTH), Ok(Upstream::Remote));
        assert_eq!(first_attempt(Route::RemoteFirst, REMOTE), Ok(Upstream::Remote));
        assert_eq!(first_attempt(Route::RemoteFirst, LOCAL), Ok(Upstream::Local));
        assert!(first_attempt(Route::RemoteFirst, NONE).is_err());
        assert_eq!(first_attempt(Route::LocalFirst, BOTH), Ok(Upstream::Local));
        assert_eq!(first_attempt(Route::LocalFirst, LOCAL), Ok(Upstream::Local));
        assert_eq!(first_attempt(Route::LocalFirst, REMOTE), Ok(Upstream::Remote));
        assert!(first_attempt(Route::LocalFirst, NONE).is_err());
    }

    #[test]
    fn second_attempt_only_for_eligible_failures_on_first_routes() {
        // 可回落:远端失败 → 本地,本地失败 → 远端
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Eligible, true), Some(Upstream::Local));
        assert_eq!(second_attempt(Route::LocalFirst, BOTH, Upstream::Local, Failure::Eligible, true), Some(Upstream::Remote));
        // 不回落:鉴权、请求错误、已发出内容、*-only、另一边没配
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Auth, true), None);
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Request, true), None);
        assert_eq!(second_attempt(Route::RemoteFirst, BOTH, Upstream::Remote, Failure::Eligible, false), None);
        assert_eq!(second_attempt(Route::RemoteOnly, BOTH, Upstream::Remote, Failure::Eligible, true), None);
        assert_eq!(second_attempt(Route::LocalOnly, BOTH, Upstream::Local, Failure::Eligible, true), None);
        assert_eq!(second_attempt(Route::RemoteFirst, REMOTE, Upstream::Remote, Failure::Eligible, true), None);
        assert_eq!(second_attempt(Route::LocalFirst, LOCAL, Upstream::Local, Failure::Eligible, true), None);
        // 路由与首试不一致的组合(不会发生)一律不换
        assert_eq!(second_attempt(Route::LocalFirst, BOTH, Upstream::Remote, Failure::Eligible, true), None);
    }
}
