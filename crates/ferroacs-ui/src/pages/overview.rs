//! Login, dashboard, reports, devices.

use ferroacs_model::api::LoginFailure;
use leptos::prelude::*;
use leptos_router::hooks::{use_navigate, use_params_map, use_query_map};

use crate::components::{
    ConfirmButton, Empty, ErrorState, HBars, Icon, LinkButton, Loading, StackedBars, ago, badge,
    fmt_time, js_escape, msg, severity_badge, status_badge, thousands, toaster, view_result,
};
use crate::server::{
    Dashboard, DeviceView, LoginProvider, auth_config, delete_override, device_action,
    enqueue_command, get_dashboard, get_device, login, search_devices, set_override, unit_types,
};

#[component]
pub fn Login() -> impl IntoView {
    let config = Resource::new(|| (), |()| auth_config());
    view! {
        <div class="login">
            <div class="card">
                <div class="brand"><div class="logo"><Icon name="zap"/></div><span>"ferroacs"</span></div>
                <Suspense fallback=|| view! { <Loading rows=4/> }>
                    {move || config.get().map(|c| match c {
                        Ok(None) => view! { <PasswordLogin/> }.into_any(),
                        Ok(Some(providers)) => view! { <ProviderLogin providers=providers/> }.into_any(),
                        Err(e) => view! { <ErrorState error=e/> }.into_any(),
                    })}
                </Suspense>
            </div>
        </div>
    }
}

#[component]
fn LoginTitle() -> impl IntoView {
    view! {
        <div>
            <h1>"Sign in"</h1>
            <p class="muted small">"TR-069 & TR-369 device management"</p>
        </div>
    }
}

/// One link per identity provider, and why the last attempt failed.
#[component]
fn ProviderLogin(providers: Vec<LoginProvider>) -> impl IntoView {
    let query = use_query_map();
    let error = move || {
        query.with(|q| q.get("error")).map(|code| {
            // Only known codes are explained; nothing from the URL is shown.
            LoginFailure::from_code(&code)
                .unwrap_or(LoginFailure::LoginFailed)
                .message()
        })
    };
    let return_to = move || {
        query
            .with(|q| q.get("return_to"))
            .map(|r| format!("?return_to={}", js_escape(&r)))
            .unwrap_or_default()
    };
    let none = providers.is_empty();
    view! {
        <div class="card-body stack">
            <LoginTitle/>
            {move || error().map(|message| view! { <p class="error" role="alert">{message}</p> })}
            {none.then(|| view! { <p class="small">"No identity provider is set up for signing in here."</p> })}
            {providers.into_iter().map(|p| if p.available {
                let (id, return_to) = (p.id, return_to);
                // `rel="external"`: the router must leave this to the browser.
                view! { <a class="btn primary" rel="external" href=move || format!("/auth/oidc/{id}/login{}", return_to())>{format!("Sign in with {}", p.display_name)}</a> }.into_any()
            } else {
                view! { <button class="btn" type="button" disabled=true>{format!("{} is unavailable", p.display_name)}</button> }.into_any()
            }).collect_view()}
        </div>
    }
}

#[component]
fn PasswordLogin() -> impl IntoView {
    let user = RwSignal::new(String::new());
    let pass = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        busy.set(true);
        let (u, p) = (user.get_untracked(), pass.get_untracked());
        leptos::task::spawn_local(async move {
            match login(u, p).await {
                Ok(_) =>
                {
                    #[cfg(feature = "hydrate")]
                    if let Some(w) = web_sys::window() {
                        let _ = w.location().set_href("/");
                    }
                }
                Err(e) => {
                    error.set(Some(msg(&e)));
                    busy.set(false);
                }
            }
        });
    };
    view! {
        <form class="card-body stack" on:submit=submit>
            <LoginTitle/>
            <div class="field">
                <label for="u">"Username"</label>
                <input id="u" class="input" autocomplete="username" required prop:value=move || user.get() on:input=move |e| user.set(event_target_value(&e))/>
            </div>
            <div class="field">
                <label for="p">"Password"</label>
                <input id="p" class="input" type="password" autocomplete="current-password" required prop:value=move || pass.get() on:input=move |e| pass.set(event_target_value(&e))/>
                <Show when=move || error.get().is_some()><span class="error">{move || error.get()}</span></Show>
            </div>
            <button class="btn primary" type="submit" disabled=move || busy.get()>{move || if busy.get() { "Signing in…" } else { "Sign in" }}</button>
        </form>
    }
}

#[component]
pub fn DashboardPage() -> impl IntoView {
    let data = Resource::new(|| (), |()| get_dashboard(24));
    view! {
        <div class="page-head">
            <div><h1>"Dashboard"</h1><div class="sub">"Fleet health over the last 24 hours"</div></div>
            <div class="actions"><LinkButton href="/devices".into() primary=true>"Browse devices"</LinkButton></div>
        </div>
        <Transition fallback=|| view! { <div class="card"><Loading rows=6/></div> }>
            {move || view_result(data.get(), |d: Dashboard| {
                let s = d.stats;
                #[allow(clippy::cast_precision_loss)]
                let active_pct = if s.devices > 0 { s.active_24h as f64 / s.devices as f64 * 100.0 } else { 0.0 };
                view! {
                    <div class="stack">
                        <div class="grid stats">
                            <div class="card stat accent"><div class="label">"Devices"</div><div class="value">{thousands(s.devices)}</div><div class="hint">{format!("{active_pct:.0}% active in 24h")}</div></div>
                            <div class="card stat"><div class="label">"Active (24h)"</div><div class="value">{thousands(s.active_24h)}</div><div class="hint">"informed recently"</div></div>
                            <div class="card stat"><div class="label">"Sessions (24h)"</div><div class="value">{thousands(s.sessions_24h)}</div><div class="hint">{format!("{} with errors", thousands(s.errors_24h))}</div></div>
                            <div class="card stat"><div class="label">"Running jobs"</div><div class="value">{thousands(s.jobs_running)}</div><div class="hint">{format!("{} unit types", s.unit_types)}</div></div>
                            <div class="card stat"><div class="label">"Syslog (24h)"</div><div class="value">{thousands(s.syslog_24h)}</div><div class="hint">"messages received"</div></div>
                        </div>
                        <div class="grid two">
                            <div class="card"><div class="card-head"><h2>"Provisioning sessions"</h2><span class="muted small">"per hour, by outcome"</span></div>
                                <div class="card-body"><StackedBars points=d.provisioning/></div></div>
                            <div class="card"><div class="card-head"><h2>"Software versions"</h2><span class="muted small">"devices"</span></div>
                                <div class="card-body"><HBars counts=d.versions/></div></div>
                        </div>
                        <div class="card"><div class="card-head"><h2>"Syslog by severity"</h2></div>
                            <div class="card-body"><StackedBars points=d.syslog label=sev_label/></div></div>
                    </div>
                }
            })}
        </Transition>
    }
}

fn sev_label(k: &str) -> String {
    match k {
        "0" => "emergency",
        "1" => "alert",
        "2" => "critical",
        "3" => "error",
        "4" => "warning",
        "5" => "notice",
        "6" => "info",
        _ => "debug",
    }
    .to_owned()
}

#[component]
pub fn ReportsPage() -> impl IntoView {
    let hours = RwSignal::new(168i64);
    let data = Resource::new(move || hours.get(), get_dashboard);
    view! {
        <div class="page-head">
            <div><h1>"Reports"</h1><div class="sub">"Provisioning, syslog and software distribution"</div></div>
            <div class="actions">
                <select class="input" style="width:auto" on:change=move |e| hours.set(event_target_value(&e).parse().unwrap_or(168))>
                    <option value="24">"Last 24 hours"</option>
                    <option value="168" selected>"Last 7 days"</option>
                    <option value="720">"Last 30 days"</option>
                </select>
            </div>
        </div>
        <Transition fallback=|| view! { <div class="card"><Loading rows=8/></div> }>
            {move || view_result(data.get(), |d: Dashboard| view! {
                <div class="stack">
                    <div class="card"><div class="card-head"><h2>"Provisioning outcomes"</h2></div><div class="card-body"><StackedBars points=d.provisioning slots=usize::try_from(hours.get_untracked()).unwrap_or(168)/></div></div>
                    <div class="grid two">
                        <div class="card"><div class="card-head"><h2>"Syslog by severity"</h2></div><div class="card-body"><StackedBars points=d.syslog label=sev_label slots=usize::try_from(hours.get_untracked()).unwrap_or(168)/></div></div>
                        <div class="card"><div class="card-head"><h2>"Software versions"</h2></div><div class="card-body"><HBars counts=d.versions/></div></div>
                    </div>
                </div>
            })}
        </Transition>
    }
}

#[component]
pub fn DevicesPage() -> impl IntoView {
    let q = use_query_map();
    let search = RwSignal::new(q.get_untracked().get("q").unwrap_or_default());
    Effect::new(move |_| search.set(q.get().get("q").unwrap_or_default()));
    let types = Resource::new(|| (), |()| unit_types());
    let unit_type = RwSignal::new(None::<i64>);
    let list = Resource::new(
        move || (search.get(), unit_type.get()),
        |(s, ut)| search_devices(s, ut, None),
    );
    view! {
        <div class="page-head">
            <div><h1>"Devices"</h1><div class="sub">"Search by device id, serial number or IP address"</div></div>
        </div>
        <div class="card">
            <div class="card-head">
                <div class="row" style="flex:1">
                    <input class="input" style="max-width:340px" type="search" placeholder="Filter…" prop:value=move || search.get()
                        on:input=move |e| search.set(event_target_value(&e))/>
                    <select class="input" style="max-width:220px" on:change=move |e| unit_type.set(event_target_value(&e).parse().ok())>
                        <option value="">"All unit types"</option>
                        <Transition>{move || types.get().and_then(Result::ok).map(|ts| ts.into_iter().map(|t| view! {
                            <option value=t.unit_type.id.get().to_string()>{t.unit_type.name.to_string()}</option>
                        }).collect_view())}</Transition>
                    </select>
                </div>
            </div>
            <Transition fallback=|| view! { <Loading rows=8/> }>
                {move || view_result(list.get(), |rows: Vec<ferroacs_model::api::DeviceSummary>| {
                    if rows.is_empty() {
                        return view! { <Empty title="No devices found" hint="Devices appear here after their first contact."/> }.into_any();
                    }
                    view! {
                        <div class="table-wrap">
                            <table class="table cards">
                                <thead><tr><th>"Device"</th><th>"Protocol"</th><th>"Software"</th><th>"IP"</th><th>"Last contact"</th><th>"Next due"</th></tr></thead>
                                <tbody>
                                    {rows.into_iter().map(|d| {
                                        let id = d.device_id.to_string();
                                        let stale = d.next_inform_due.is_some_and(|t| t < time::OffsetDateTime::now_utc() - time::Duration::hours(1));
                                        view! {
                                            <tr>
                                                <td data-label="Device"><a class="mono" href=format!("/devices/{}", js_escape(&id))>{id.clone()}</a></td>
                                                <td data-label="Protocol">{badge("plain", d.protocol.as_str().to_uppercase())}</td>
                                                <td data-label="Software" class="mono">{d.software_version.unwrap_or_default()}</td>
                                                <td data-label="IP" class="mono">{d.ip.unwrap_or_default()}</td>
                                                <td data-label="Last contact">{ago(d.last_inform_at)}</td>
                                                <td data-label="Next due">{if stale { badge("warn", "overdue").into_any() } else { view! { <span>{d.next_inform_due.map(fmt_time).unwrap_or_default()}</span> }.into_any() }}</td>
                                            </tr>
                                        }
                                    }).collect_view()}
                                </tbody>
                            </table>
                        </div>
                    }.into_any()
                })}
            </Transition>
        </div>
    }
}

#[component]
pub fn DevicePage() -> impl IntoView {
    let params = use_params_map();
    let id = move || params.get().get("id").unwrap_or_default();
    let data = Resource::new(id, get_device);
    let tab = RwSignal::new("overview");
    let filter = RwSignal::new(String::new());
    let toast = toaster();
    let act = move |action: &'static str| {
        let i = id();
        leptos::task::spawn_local(async move {
            match device_action(i, action.into()).await {
                Ok(m) => {
                    toast.ok(m);
                    data.refetch();
                }
                Err(e) => toast.error(msg(&e)),
            }
        });
    };
    let new_path = RwSignal::new(String::new());
    let new_value = RwSignal::new(String::new());
    let cmd_kind = RwSignal::new("get_instances".to_owned());
    let cmd_target = RwSignal::new("Device.".to_owned());
    let cmd_args = RwSignal::new(String::new());
    view! {
        <Transition fallback=|| view! { <div class="card"><Loading rows=8/></div> }>
            {move || view_result(data.get(), |v: DeviceView| {
                let d = v.detail.clone();
                let s = d.summary.clone();
                let did = s.device_id.to_string();
                let did2 = did.clone();
                let did_cmd = did.clone();
                let cmds = v.commands.clone();
                view! {
                    <div class="crumbs"><a href="/devices">"Devices"</a>" / "<a href=format!("/unit-types/{}", s.unit_type_id)>{v.unit_type.clone()}</a></div>
                    <div class="page-head">
                        <div>
                            <h1 class="mono">{did.clone()}</h1>
                            <div class="sub row">
                                {badge("plain", s.protocol.as_str().to_uppercase())}
                                {badge("primary", format!("profile {}", v.profile))}
                                {status_badge(d.mode.as_str())}
                                {d.pending_action.map(|a| badge("warn", format!("pending {}", a.as_str().replace('_', " "))))}
                            </div>
                        </div>
                        <Show when=move || v.can_write>
                            <div class="actions">
                                <button class="btn primary" on:click=move |_| act("kick")><Icon name="zap"/>"Kick"</button>
                                <button class="btn" on:click=move |_| act("read_all")>"Read all"</button>
                                <button class="btn" on:click=move |_| act("regular")>"Regular"</button>
                                <ConfirmButton label="Reboot" title="Reboot device?" message="The device reboots in its next disruptive service window.".into() on_confirm=move || act("reboot")/>
                                <ConfirmButton label="Factory reset" title="Factory reset?" message="All local configuration on the device will be lost. This cannot be undone.".into() class="danger" on_confirm=move || act("factory_reset")/>
                            </div>
                        </Show>
                    </div>
                    <div class="tabs" role="tablist">
                        {["overview", "parameters", "overrides", "commands", "syslog", "jobs"].into_iter().map(|t| view! {
                            <button role="tab" aria-selected=move || (tab.get() == t).to_string() on:click=move |_| tab.set(t)>{t}</button>
                        }).collect_view()}
                    </div>
                    {match tab.get() {
                        "overview" => view! {
                            <div class="grid two">
                                <div class="card"><div class="card-head"><h2>"Status"</h2></div><div class="card-body">
                                    <dl class="kv">
                                        <dt>"Serial"</dt><dd class="mono">{s.serial.clone().unwrap_or_default()}</dd>
                                        <dt>"Software"</dt><dd class="mono">{s.software_version.clone().unwrap_or_default()}</dd>
                                        <dt>"IP address"</dt><dd class="mono">{s.ip.clone().unwrap_or_default()}</dd>
                                        <dt>"First seen"</dt><dd>{d.first_seen_at.map(fmt_time).unwrap_or_default()}</dd>
                                        <dt>"Last contact"</dt><dd>{ago(s.last_inform_at)}</dd>
                                        <dt>"Next due"</dt><dd>{s.next_inform_due.map(fmt_time).unwrap_or_default()}</dd>
                                        <dt>"Interval"</dt><dd>{d.periodic_interval.map(|p| format!("{p} s")).unwrap_or_default()}</dd>
                                    </dl></div></div>
                                <div class="card"><div class="card-head"><h2>"Management"</h2></div><div class="card-body">
                                    <dl class="kv">
                                        <dt>"CR URL"</dt><dd class="mono">{d.connection_request_url.clone().unwrap_or_default()}</dd>
                                        <dt>"UDP CR address"</dt><dd class="mono">{d.udp_connection_request_address.clone().unwrap_or_default()}</dd>
                                        <dt>"Current task"</dt><dd>{d.current_job.as_ref().map_or_else(|| "none".into(), |j| format!("{:?} {}", j.kind, j.job_id.map(|i| format!("(job {i})")).unwrap_or_default()))}</dd>
                                        <dt>"Comment"</dt><dd>{d.comment.clone()}</dd>
                                        <dt>"Inspection"</dt><dd>{d.inspection_message.clone().unwrap_or_default()}</dd>
                                    </dl>
                                    <Show when=move || v.can_write>
                                        <div class="row" style="margin-top:var(--space-4)">
                                            <select class="input" style="max-width:240px" on:change={let did = did2.clone(); move |e| {
                                                let val = event_target_value(&e); let did = did.clone();
                                                leptos::task::spawn_local(async move {
                                                    match device_action(did, format!("move:{val}")).await { Ok(_) => { toast.ok("Moved"); data.refetch(); } Err(e) => toast.error(msg(&e)) }
                                                });
                                            }}>
                                                <option>"Move to profile…"</option>
                                                {v.profiles.iter().map(|(pid, n)| view! { <option value=pid.to_string()>{n.clone()}</option> }).collect_view()}
                                            </select>
                                        </div>
                                    </Show>
                                </div></div>
                            </div>
                        }.into_any(),
                        "parameters" => {
                            let params = d.params.clone();
                            view! {
                                <div class="card">
                                    <div class="card-head"><input class="input" style="max-width:360px" placeholder="Filter parameters…" prop:value=move || filter.get() on:input=move |e| filter.set(event_target_value(&e))/>
                                        <span class="muted small">{format!("{} parameters", params.len())}</span></div>
                                    <div class="table-wrap"><table class="table cards">
                                        <thead><tr><th>"Path"</th><th>"Value"</th><th>"Type"</th><th>"Writable"</th></tr></thead>
                                        <tbody>{move || {
                                            let f = filter.get().to_lowercase();
                                            params.iter().filter(|(p, _)| f.is_empty() || p.as_str().to_lowercase().contains(&f)).take(500).map(|(p, e)| view! {
                                                <tr><td data-label="Path" class="mono">{p.to_string()}</td><td data-label="Value" class="mono wrap">{e.v.clone()}</td>
                                                    <td data-label="Type">{e.t.xsd_name()}</td><td data-label="Writable">{match e.w { Some(true) => "yes", Some(false) => "no", None => "" }}</td></tr>
                                            }).collect_view()
                                        }}</tbody>
                                    </table></div>
                                </div>
                            }.into_any()
                        }
                        "overrides" => {
                            let did3 = did.clone();
                            view! {
                                <div class="card">
                                    <div class="card-head"><h2>"Device overrides"</h2><span class="muted small">"Win over profile values and rules"</span></div>
                                    <Show when=move || v.can_write>
                                        <form class="card-body form-grid" on:submit={let did = did3.clone(); move |ev: leptos::ev::SubmitEvent| {
                                            ev.prevent_default();
                                            let (did, p, val) = (did.clone(), new_path.get_untracked(), new_value.get_untracked());
                                            leptos::task::spawn_local(async move {
                                                match set_override(did, p, "string".into(), val).await { Ok(()) => { toast.ok("Override saved"); data.refetch(); } Err(e) => toast.error(msg(&e)) }
                                            });
                                        }}>
                                            <div class="field"><label>"Parameter"</label><input class="input mono" placeholder="Device.WiFi.SSID.1.SSID" prop:value=move || new_path.get() on:input=move |e| new_path.set(event_target_value(&e))/></div>
                                            <div class="field"><label>"Value"</label><input class="input" prop:value=move || new_value.get() on:input=move |e| new_value.set(event_target_value(&e))/></div>
                                            <div class="field" style="justify-content:flex-end"><button class="btn primary" type="submit"><Icon name="plus"/>"Set override"</button></div>
                                        </form>
                                    </Show>
                                    {if d.overrides.is_empty() { view! { <Empty title="No overrides" hint="This device uses its profile values."/> }.into_any() } else { view! {
                                        <div class="table-wrap"><table class="table cards"><thead><tr><th>"Path"</th><th>"Value"</th><th></th></tr></thead><tbody>
                                            {d.overrides.iter().map(|(p, val)| { let (did, p2) = (did.clone(), p.to_string()); view! {
                                                <tr><td data-label="Path" class="mono">{p.to_string()}</td><td data-label="Value" class="mono">{val.value().to_owned()}</td>
                                                <td>{v.can_write.then(|| view! { <ConfirmButton label="Remove" title="Remove override?" message=format!("{p2} falls back to the profile value.") class="sm danger"
                                                    on_confirm=move || { let (did, p) = (did.clone(), p2.clone()); leptos::task::spawn_local(async move {
                                                        match delete_override(did, p).await { Ok(()) => { toast.ok("Removed"); data.refetch(); } Err(e) => toast.error(msg(&e)) } }); }/> })}</td></tr>
                                            }}).collect_view()}
                                        </tbody></table></div>
                                    }.into_any() }}
                                </div>
                            }.into_any()
                        }
                        "commands" => {
                            let is_usp = s.protocol == ferroacs_model::device::Protocol::Usp;
                            let send_cmd = move |ev: leptos::ev::SubmitEvent| {
                                ev.prevent_default();
                                let k = cmd_kind.get_untracked();
                                let target = cmd_target.get_untracked();
                                let extra = cmd_args.get_untracked();
                                let kv: std::collections::BTreeMap<String, String> = extra
                                    .lines()
                                    .filter_map(|l| l.split_once('='))
                                    .map(|(a, b)| (a.trim().to_owned(), b.trim().to_owned()))
                                    .collect();
                                let payload = match k.as_str() {
                                    "add_object" => serde_json::json!({"kind": "add_object", "object": target, "params": kv}),
                                    "delete_object" => serde_json::json!({"kind": "delete_object", "object": target}),
                                    "operate" => serde_json::json!({"kind": "operate", "command": target, "args": kv}),
                                    "get_supported_protocol" => serde_json::json!({"kind": "get_supported_protocol"}),
                                    "get_attributes" => serde_json::json!({"kind": "get_attributes", "names": [target]}),
                                    "set_attributes" => serde_json::json!({"kind": "set_attributes", "attrs": [{
                                        "name": target,
                                        "notification_change": true,
                                        "notification": extra.trim().parse::<u8>().unwrap_or(2),
                                        "access_list_change": false,
                                        "access_list": [],
                                    }]}),
                                    "upload" => serde_json::json!({"kind": "upload", "file_type": if target.trim().is_empty() { "1 Vendor Configuration File".to_owned() } else { target }, "delay_seconds": 0}),
                                    "schedule_inform" => serde_json::json!({"kind": "schedule_inform", "delay_seconds": target.trim().parse::<u32>().unwrap_or(60)}),
                                    "subscribe" => serde_json::json!({"kind": "subscribe", "id": extra.trim(), "notif_type": "ValueChange", "reference_list": target, "persistent": true}),
                                    "unsubscribe" => serde_json::json!({"kind": "unsubscribe", "id": target}),
                                    _ => serde_json::json!({"kind": "get_instances", "paths": [target], "first_level_only": false}),
                                };
                                let did = did_cmd.clone();
                                leptos::task::spawn_local(async move {
                                    match enqueue_command(did, payload.to_string(), true).await {
                                        Ok(cid) => {
                                            toast.ok(format!("Command #{cid} queued"));
                                            data.refetch();
                                        }
                                        Err(e) => toast.error(msg(&e)),
                                    }
                                });
                            };
                            view! {
                                <div class="stack">
                                    <Show when=move || v.can_write>
                                        <form class="card card-body stack" on:submit=send_cmd.clone()>
                                            <div class="form-grid">
                                                <div class="field"><label>"Command"</label>
                                                    <select class="input" on:change=move |e| cmd_kind.set(event_target_value(&e))>
                                                        <option value="get_instances" selected=move || cmd_kind.get() == "get_instances">"Get instances"</option>
                                                        <option value="add_object" selected=move || cmd_kind.get() == "add_object">"Add object"</option>
                                                        <option value="delete_object" selected=move || cmd_kind.get() == "delete_object">"Delete object"</option>
                                                        {is_usp.then(|| view! {
                                                            <option value="operate" selected=move || cmd_kind.get() == "operate">"USP Operate"</option>
                                                            <option value="get_supported_protocol" selected=move || cmd_kind.get() == "get_supported_protocol">"USP Supported protocol"</option>
                                                            <option value="subscribe" selected=move || cmd_kind.get() == "subscribe">"USP Subscribe (ValueChange)"</option>
                                                            <option value="unsubscribe" selected=move || cmd_kind.get() == "unsubscribe">"USP Unsubscribe"</option>
                                                        })}
                                                        {(!is_usp).then(|| view! {
                                                            <option value="get_attributes" selected=move || cmd_kind.get() == "get_attributes">"CWMP GetParameterAttributes"</option>
                                                            <option value="set_attributes" selected=move || cmd_kind.get() == "set_attributes">"CWMP SetParameterAttributes"</option>
                                                            <option value="upload" selected=move || cmd_kind.get() == "upload">"CWMP Upload"</option>
                                                            <option value="schedule_inform" selected=move || cmd_kind.get() == "schedule_inform">"CWMP ScheduleInform"</option>
                                                        })}
                                                    </select>
                                                </div>
                                                <div class="field"><label>"Path / Command / File type"</label>
                                                    <input class="input mono" placeholder="Device.SelfTestDiagnostics() or Device.NAT.PortMapping." prop:value=move || cmd_target.get() on:input=move |e| cmd_target.set(event_target_value(&e))/>
                                                </div>
                                                <div class="field"><label>"Args (`Key=Value` per line, or notification/sub ID)"</label>
                                                    <input class="input mono" placeholder="Host=1.1.1.1" prop:value=move || cmd_args.get() on:input=move |e| cmd_args.set(event_target_value(&e))/>
                                                </div>
                                                <div class="field" style="justify-content:flex-end">
                                                    <button class="btn primary" type="submit"><Icon name="zap"/>"Run & kick"</button>
                                                </div>
                                            </div>
                                        </form>
                                    </Show>
                                    <div class="card">
                                        <div class="card-head"><h2>"Recent commands"</h2>
                                            <button class="btn sm" on:click=move |_| data.refetch()>"Refresh"</button>
                                        </div>
                                        {if cmds.is_empty() { view! { <Empty title="No commands yet" hint="Run TR-069 or TR-369 commands above or via the CLI."/> }.into_any() } else { view! {
                                            <div class="table-wrap"><table class="table cards">
                                                <thead><tr><th>"#"</th><th>"Kind"</th><th>"Status"</th><th>"Created"</th><th>"Result / Error"</th></tr></thead>
                                                <tbody>{cmds.iter().map(|c| {
                                                    let detail_text = c.error.clone().unwrap_or_else(|| {
                                                        c.result.as_ref().map(|r| serde_json::to_string(r).unwrap_or_default()).unwrap_or_default()
                                                    });
                                                    view! {
                                                        <tr>
                                                            <td data-label="#" class="num">{c.id}</td>
                                                            <td data-label="Kind">{badge("plain", c.kind.clone())}</td>
                                                            <td data-label="Status">{status_badge(c.status.as_str())}</td>
                                                            <td data-label="Created">{fmt_time(c.created_at)}</td>
                                                            <td data-label="Result" class="mono small wrap">{detail_text}</td>
                                                        </tr>
                                                    }
                                                }).collect_view()}</tbody>
                                            </table></div>
                                        }.into_any() }}
                                    </div>
                                </div>
                            }.into_any()
                        }
                        "syslog" => view! { <SyslogTable rows=v.syslog.clone()/> }.into_any(),
                        _ => view! {
                            <div class="card">
                                {if d.job_history.is_empty() { view! { <Empty title="No jobs yet"/> }.into_any() } else { view! {
                                    <div class="table-wrap"><table class="table cards"><thead><tr><th>"Job"</th><th>"Runs"</th><th>"Last run"</th><th>"Status"</th></tr></thead><tbody>
                                        {d.job_history.iter().map(|(j, h)| view! {
                                            <tr><td data-label="Job"><a href=format!("/jobs/{j}")>{format!("#{j}")}</a></td><td data-label="Runs" class="num">{h.runs}</td>
                                            <td data-label="Last run">{fmt_time(h.last_run)}</td><td data-label="Status">{status_badge(h.last_status.as_str())}</td></tr>
                                        }).collect_view()}
                                    </tbody></table></div>
                                }.into_any() }}
                            </div>
                        }.into_any(),
                    }}
                }
            })}
        </Transition>
    }
}

#[component]
pub fn SyslogTable(rows: Vec<ferroacs_model::api::Row>) -> impl IntoView {
    if rows.is_empty() {
        return view! { <div class="card"><Empty title="No messages" hint="Syslog messages from devices appear here."/></div> }.into_any();
    }
    view! {
        <div class="card"><div class="table-wrap"><table class="table cards">
            <thead><tr><th>"Time"</th><th>"Severity"</th><th>"Device"</th><th>"Tag"</th><th>"Message"</th></tr></thead>
            <tbody>{rows.into_iter().map(|r| view! {
                <tr><td data-label="Time">{fmt_time(r.time)}</td><td data-label="Severity">{severity_badge(r.severity)}</td>
                    <td data-label="Device" class="mono">{r.device_id.clone().map(|d| view! { <a href=format!("/devices/{}", js_escape(&d))>{d.clone()}</a> })}</td>
                    <td data-label="Tag" class="mono">{r.tag}</td><td data-label="Message" class="wrap">{r.message}</td></tr>
            }).collect_view()}</tbody>
        </table></div></div>
    }
    .into_any()
}

#[component]
pub fn NotFound() -> impl IntoView {
    let nav = use_navigate();
    view! {
        <div class="state"><div class="icon"><Icon name="alert"/></div><h3>"Page not found"</h3>
            <button class="btn" on:click=move |_| nav("/", Default::default())>"Back to dashboard"</button></div>
    }
}
