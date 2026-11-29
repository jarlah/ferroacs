//! Unit types, profiles, groups, jobs (incl. rollout wizard), files, syslog, users, cluster.

use ferroacs_model::api::Token;
use leptos::prelude::*;
use leptos_router::hooks::{use_navigate, use_params_map, use_query_map};

use super::overview::SyslogTable;
use crate::components::{
    ConditionBuilder, ConfirmButton, EditRow, Empty, Icon, LinkButton, Loading, StackedBars,
    ValuesEditor, ago, badge, build_filter, build_values, fmt_time, js_escape, msg, status_badge,
    thousands, toaster, view_result,
};
use crate::server::{
    JobRow, JobView, LinkedIdentity, ProfileView, SessionRow, UnitTypeRow, UnitTypeView, UserList,
    UserView, all_jobs, create_group, create_job, create_profile, create_unit_type, create_user,
    delete_user, get_job, get_profile, get_unit_type, grant, group_count, job_status,
    link_identity, nodes, revoke, revoke_access, revoke_session, revoke_sessions, revoke_token,
    revoke_tokens, save_profile, set_profile_param, syslog_search, trigger_releases, unit_types,
    unlink_identity, user_detail, user_sessions, user_tokens, users,
};

fn param_i64(key: &'static str) -> impl Fn() -> i64 + Copy {
    let params = use_params_map();
    move || {
        params
            .get()
            .get(key)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }
}

#[component]
pub fn UnitTypesPage() -> impl IntoView {
    let list = Resource::new(|| (), |()| unit_types());
    let name = RwSignal::new(String::new());
    let protocol = RwSignal::new("cwmp".to_owned());
    let creating = RwSignal::new(false);
    let toast = toaster();
    let nav = use_navigate();
    let create = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let (n, p) = (name.get_untracked(), protocol.get_untracked());
        let nav = nav.clone();
        leptos::task::spawn_local(async move {
            match create_unit_type(n, p, String::new()).await {
                Ok(id) => {
                    toast.ok("Unit type created");
                    nav(&format!("/unit-types/{id}"), Default::default());
                }
                Err(e) => toast.error(msg(&e)),
            }
        });
    };
    view! {
        <div class="page-head">
            <div><h1>"Unit types"</h1><div class="sub">"Device models with their parameter schema, profiles and jobs"</div></div>
            <div class="actions"><button class="btn primary" on:click=move |_| creating.update(|c| *c = !*c)><Icon name="plus"/>"New unit type"</button></div>
        </div>
        <Show when=move || creating.get()>
            <form class="card card-body form-grid" style="margin-bottom:var(--space-4)" on:submit=create.clone()>
                <div class="field"><label>"Name (ProductClass)"</label><input class="input" required prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></div>
                <div class="field"><label>"Protocol"</label><select class="input" on:change=move |e| protocol.set(event_target_value(&e))>
                    <option value="cwmp">"TR-069 (CWMP)"</option><option value="usp">"TR-369 (USP)"</option></select></div>
                <div class="field" style="justify-content:flex-end"><button class="btn primary" type="submit">"Create"</button></div>
            </form>
        </Show>
        <div class="card">
            <Transition fallback=|| view! { <Loading/> }>
                {move || view_result(list.get(), |rows: Vec<UnitTypeRow>| {
                    if rows.is_empty() { return view! { <Empty title="No unit types yet" hint="Create one, or enable discovery to learn them from devices."/> }.into_any(); }
                    view! { <div class="table-wrap"><table class="table cards">
                        <thead><tr><th>"Name"</th><th>"Protocol"</th><th>"Vendor"</th><th>"Parameters"</th><th>"Profiles"</th><th>"Devices"</th></tr></thead>
                        <tbody>{rows.into_iter().map(|r| view! {
                            <tr><td data-label="Name"><a href=format!("/unit-types/{}", r.unit_type.id)>{r.unit_type.name.to_string()}</a></td>
                                <td data-label="Protocol">{badge("plain", r.unit_type.protocol.as_str().to_uppercase())}</td>
                                <td data-label="Vendor">{r.unit_type.vendor.clone()}</td>
                                <td data-label="Parameters" class="num">{r.unit_type.schema.len()}</td>
                                <td data-label="Profiles" class="num">{r.profiles}</td>
                                <td data-label="Devices" class="num">{thousands(r.devices)}</td></tr>
                        }).collect_view()}</tbody></table></div> }.into_any()
                })}
            </Transition>
        </div>
    }
}

#[component]
pub fn UnitTypePage() -> impl IntoView {
    let id = param_i64("id");
    let data = Resource::new(id, get_unit_type);
    let tab = RwSignal::new("profiles");
    let toast = toaster();
    let pname = RwSignal::new(String::new());
    let gname = RwSignal::new(String::new());
    let gconds = RwSignal::new(Vec::<EditRow>::new());
    let pfilter = RwSignal::new(String::new());
    view! {
        <Transition fallback=|| view! { <div class="card"><Loading rows=8/></div> }>
            {move || view_result(data.get(), |v: UnitTypeView| {
                let ut = v.unit_type.clone();
                let utid = ut.id.get();
                let w = v.can_write;
                view! {
                    <div class="crumbs"><a href="/unit-types">"Unit types"</a></div>
                    <div class="page-head">
                        <div><h1>{ut.name.to_string()}</h1>
                            <div class="sub row">{badge("plain", ut.protocol.as_str().to_uppercase())}<span>{format!("{} parameters · {} profiles · {} jobs", ut.schema.len(), v.profiles.len(), v.jobs.len())}</span></div></div>
                        <div class="actions"><LinkButton href=format!("/jobs/new?unit_type={utid}") primary=true><Icon name="plus"/>"New job"</LinkButton></div>
                    </div>
                    <div class="tabs" role="tablist">
                        {["profiles", "parameters", "groups", "jobs", "files", "syslog events", "heartbeats", "triggers"].into_iter().map(|t| view! {
                            <button role="tab" aria-selected=move || (tab.get() == t).to_string() on:click=move |_| tab.set(t)>{t}</button>
                        }).collect_view()}
                    </div>
                    {match tab.get() {
                        "profiles" => view! {
                            <div class="card">
                                <Show when=move || w>
                                    <form class="card-head" on:submit=move |ev: leptos::ev::SubmitEvent| { ev.prevent_default(); let n = pname.get_untracked();
                                        leptos::task::spawn_local(async move { match create_profile(utid, n).await { Ok(_) => { toast.ok("Profile created"); data.refetch(); } Err(e) => toast.error(msg(&e)) } }); }>
                                        <input class="input" style="max-width:280px" placeholder="New profile name" prop:value=move || pname.get() on:input=move |e| pname.set(event_target_value(&e))/>
                                        <button class="btn" type="submit"><Icon name="plus"/>"Add"</button>
                                    </form>
                                </Show>
                                <div class="table-wrap"><table class="table cards"><thead><tr><th>"Profile"</th><th>"Values"</th><th>"Rules"</th><th>"Service window"</th></tr></thead><tbody>
                                    {v.profiles.iter().map(|p| view! {
                                        <tr><td data-label="Profile"><a href=format!("/profiles/{}", p.id)>{p.name.to_string()}</a></td>
                                        <td data-label="Values" class="num">{p.params.len()}</td>
                                        <td data-label="Rules">{if p.rules.trim().is_empty() { badge("", "none").into_any() } else { badge("primary", "defined").into_any() }}</td>
                                        <td data-label="Service window" class="mono">{p.service_window.regular.to_string()}</td></tr>
                                    }).collect_view()}
                                </tbody></table></div>
                            </div>
                        }.into_any(),
                        "parameters" => {
                            let defs: Vec<_> = ut.schema.iter().cloned().collect();
                            view! { <div class="card">
                                <div class="card-head"><input class="input" style="max-width:360px" placeholder="Filter…" prop:value=move || pfilter.get() on:input=move |e| pfilter.set(event_target_value(&e))/></div>
                                {if defs.is_empty() { view! { <Empty title="No parameters" hint="They are learnt from the first device (discovery) or defined via the API."/> }.into_any() } else { view! {
                                    <div class="table-wrap"><table class="table cards"><thead><tr><th>"Path"</th><th>"Type"</th><th>"Flags"</th><th>"Constraint"</th></tr></thead>
                                    <tbody>{move || { let f = pfilter.get().to_lowercase(); defs.iter().filter(|d| f.is_empty() || d.path.as_str().to_lowercase().contains(&f)).take(500).map(|d| view! {
                                        <tr><td data-label="Path" class="mono">{d.path.to_string()}</td><td data-label="Type">{d.ty.xsd_name()}</td>
                                        <td data-label="Flags">{badge(if d.flags.is_writable() { "primary" } else { "" }, d.flags.to_string())}</td>
                                        <td data-label="Constraint" class="mono small">{d.constraint.as_ref().map(|c| format!("{c:?}")).unwrap_or_default()}</td></tr>
                                    }).collect_view() }}</tbody></table></div> }.into_any() }}
                            </div> }.into_any()
                        }
                        "groups" => view! {
                            <div class="card">
                                <Show when=move || w>
                                    <form class="card-body stack" on:submit={ let schema = ut.schema.clone(); move |ev: leptos::ev::SubmitEvent| { ev.prevent_default();
                                        let f = match build_filter(&gconds.get_untracked(), &schema) { Ok(f) => serde_json::to_string(&f).unwrap_or_default(), Err(e) => { toast.error(e); return; } };
                                        let n = gname.get_untracked();
                                        leptos::task::spawn_local(async move { match create_group(utid, n, None, f).await { Ok(_) => { toast.ok("Group created"); gname.set(String::new()); gconds.set(Vec::new()); data.refetch(); } Err(e) => toast.error(msg(&e)) } }); } }>
                                        <div class="field" style="max-width:360px"><label>"Name"</label><input class="input" required prop:value=move || gname.get() on:input=move |e| gname.set(event_target_value(&e))/></div>
                                        <div class="field"><label>"Devices where all of these hold"</label><ConditionBuilder rows=gconds schema=ut.schema.clone()/></div>
                                        <div class="row"><button class="btn primary right" type="submit"><Icon name="plus"/>"Add group"</button></div>
                                    </form>
                                </Show>
                                {if v.groups.is_empty() { view! { <Empty title="No groups"/> }.into_any() } else { view! {
                                    <div class="table-wrap"><table class="table cards"><thead><tr><th>"Group"</th><th>"Conditions"</th><th>"Devices"</th></tr></thead><tbody>
                                        {v.groups.iter().map(|g| { let gid = g.id.get(); let count = Resource::new(move || gid, group_count); view! {
                                            <tr><td data-label="Group">{g.name.to_string()}</td><td data-label="Conditions" class="mono small wrap">{g.effective_filter.to_jsonpath()}</td>
                                            <td data-label="Devices" class="num"><Transition fallback=|| "…">{move || count.get().map(|c| c.map_or_else(|e| msg(&e), thousands))}</Transition></td></tr>
                                        }}).collect_view()}
                                    </tbody></table></div> }.into_any() }}
                            </div>
                        }.into_any(),
                        "jobs" => view! { <JobsTable rows=v.jobs.iter().cloned().map(|j| JobRow { job: j, unit_type: ut.name.to_string() }).collect()/> }.into_any(),
                        "files" => view! { <FilesCard unit_type=utid files=v.files.clone() can_write=w on_change=move || data.refetch()/> }.into_any(),
                        "syslog events" => view! { <div class="card">{if v.events.is_empty() { view! { <Empty title="No syslog events" hint="Define events to classify messages and drive triggers."/> }.into_any() } else { view! {
                            <div class="table-wrap"><table class="table cards"><thead><tr><th>"#"</th><th>"Name"</th><th>"Expression"</th><th>"Policy"</th></tr></thead><tbody>
                            {v.events.iter().map(|e| view! { <tr><td data-label="#" class="num">{e.event_no}</td><td data-label="Name">{e.name.to_string()}</td>
                                <td data-label="Expression" class="mono">{e.expression.to_string()}</td><td data-label="Policy">{badge("plain", e.store_policy.as_str())}</td></tr> }).collect_view()}
                            </tbody></table></div> }.into_any() }}</div> }.into_any(),
                        "heartbeats" => view! { <div class="card">{if v.heartbeats.is_empty() { view! { <Empty title="No heartbeats"/> }.into_any() } else { view! {
                            <div class="table-wrap"><table class="table cards"><thead><tr><th>"Name"</th><th>"Expression"</th><th>"Timeout"</th></tr></thead><tbody>
                            {v.heartbeats.iter().map(|h| view! { <tr><td data-label="Name">{h.name.to_string()}</td><td data-label="Expression" class="mono">{h.expression.to_string()}</td>
                                <td data-label="Timeout">{format!("{} h", h.timeout_hours)}</td></tr> }).collect_view()}
                            </tbody></table></div> }.into_any() }}</div> }.into_any(),
                        _ => view! { <div class="stack">{if v.triggers.is_empty() { view! { <div class="card"><Empty title="No triggers"/></div> }.into_any() } else {
                            v.triggers.iter().map(|t| { let tid = t.id.get(); let rel = Resource::new(move || (utid, tid), |(u, t)| trigger_releases(u, t)); view! {
                                <div class="card"><div class="card-head"><h3>{t.name.to_string()}</h3><div class="row">{badge("plain", t.kind.as_str())}{badge(if t.active { "ok" } else { "" }, if t.active { "active" } else { "inactive" })}{badge("warn", t.notify.as_str())}</div></div>
                                    <Transition fallback=|| view! { <Loading rows=2/> }>{move || view_result(rel.get(), |rs: Vec<ferroacs_model::api::Release>| if rs.is_empty() { view! { <Empty title="Never released"/> }.into_any() } else { view! {
                                        <div class="table-wrap"><table class="table cards"><thead><tr><th>"Released"</th><th>"Events"</th><th>"Devices"</th><th>"Notified"</th></tr></thead><tbody>
                                        {rs.into_iter().map(|r| view! { <tr><td data-label="Released">{fmt_time(r.released_at)}</td><td data-label="Events" class="num">{r.no_events}</td>
                                            <td data-label="Devices" class="num">{r.no_devices}</td><td data-label="Notified">{r.notified_at.map_or_else(|| "—".into(), fmt_time)}</td></tr> }).collect_view()}
                                        </tbody></table></div> }.into_any() })}</Transition></div>
                            }}).collect_view().into_any() }}</div> }.into_any(),
                    }}
                }
            })}
        </Transition>
    }
}

#[component]
fn FilesCard(
    unit_type: i64,
    files: Vec<ferroacs_model::api::FileMeta>,
    can_write: bool,
    on_change: impl Fn() + Send + Sync + Copy + 'static,
) -> impl IntoView {
    let kind = RwSignal::new("firmware".to_owned());
    let version = RwSignal::new(String::new());
    let toast = toaster();
    let input = NodeRef::<leptos::html::Input>::new();
    let upload = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        #[cfg(feature = "hydrate")]
        {
            let Some(el) = input.get() else { return };
            let Some(file) = el.files().and_then(|f| f.get(0)) else {
                toast.error("Choose a file");
                return;
            };
            let (k, v) = (kind.get_untracked(), version.get_untracked());
            leptos::task::spawn_local(async move {
                match crate::upload::upload(unit_type, file, &k, &v).await {
                    Ok(()) => {
                        toast.ok("Uploaded");
                        on_change();
                    }
                    Err(e) => toast.error(e),
                }
            });
        }
        let _ = (input, kind, version, unit_type, on_change, toast);
    };
    view! {
        <div class="card">
            <Show when=move || can_write>
                <form class="card-body form-grid" on:submit=upload>
                    <div class="field"><label>"File"</label><input class="input" type="file" node_ref=input/></div>
                    <div class="field"><label>"Kind"</label><select class="input" on:change=move |e| kind.set(event_target_value(&e))>
                        <option value="firmware">"Firmware image"</option><option value="vendor_config">"Vendor configuration"</option><option value="misc">"Other"</option></select></div>
                    <div class="field"><label>"Version"</label><input class="input" placeholder="2.0.0" prop:value=move || version.get() on:input=move |e| version.set(event_target_value(&e))/></div>
                    <div class="field" style="justify-content:flex-end"><button class="btn primary" type="submit"><Icon name="file"/>"Upload"</button></div>
                </form>
            </Show>
            {if files.is_empty() { view! { <Empty title="No files" hint="Upload firmware to roll it out with a job."/> }.into_any() } else { view! {
                <div class="table-wrap"><table class="table cards"><thead><tr><th>"Name"</th><th>"Kind"</th><th>"Version"</th><th>"Size"</th><th>"Uploaded"</th></tr></thead><tbody>
                {files.into_iter().map(|f| view! { <tr><td data-label="Name" class="mono">{f.name.to_string()}</td><td data-label="Kind">{badge("plain", f.kind.as_str())}</td>
                    <td data-label="Version" class="mono">{f.version.map(|v| v.to_string()).unwrap_or_default()}</td>
                    <td data-label="Size" class="num">{format!("{} KB", thousands(f.size / 1024))}</td><td data-label="Uploaded">{fmt_time(f.created_at)}</td></tr> }).collect_view()}
                </tbody></table></div> }.into_any() }}
        </div>
    }
}

#[component]
pub fn ProfilePage() -> impl IntoView {
    let id = param_i64("id");
    let data = Resource::new(id, get_profile);
    let toast = toaster();
    let rules = RwSignal::new(String::new());
    let window = RwSignal::new(String::new());
    let rules_err = RwSignal::new(None::<String>);
    let new_path = RwSignal::new(String::new());
    let new_value = RwSignal::new(String::new());
    Effect::new(move |_| {
        if let Some(Ok(v)) = data.get() {
            rules.set(v.profile.rules.clone());
            window.set(serde_json::to_string_pretty(&v.profile.service_window).unwrap_or_default());
        }
    });
    let save = move |_| {
        let (r, w) = (rules.get_untracked(), window.get_untracked());
        leptos::task::spawn_local(async move {
            match save_profile(id(), r, w).await {
                Ok(()) => {
                    rules_err.set(None);
                    toast.ok("Profile saved");
                    data.refetch();
                }
                Err(e) => {
                    rules_err.set(Some(msg(&e)));
                    toast.error("Not saved: fix the errors");
                }
            }
        });
    };
    view! {
        <Transition fallback=|| view! { <div class="card"><Loading rows=8/></div> }>
            {move || view_result(data.get(), |v: ProfileView| {
                let p = v.profile.clone();
                let w = v.can_write;
                view! {
                    <div class="crumbs"><a href="/unit-types">"Unit types"</a>" / "<a href=format!("/unit-types/{}", v.unit_type.id)>{v.unit_type.name.to_string()}</a></div>
                    <div class="page-head"><div><h1>{format!("Profile {}", p.name)}</h1><div class="sub">"Desired values, provisioning rules and service window"</div></div>
                        <Show when=move || w><div class="actions"><button class="btn primary" on:click=save>"Save rules & window"</button></div></Show></div>
                    <div class="stack">
                        <div class="card">
                            <div class="card-head"><h2>"Desired values"</h2><span class="muted small">"Layered under rules and device overrides"</span></div>
                            <Show when=move || w>
                                <form class="card-body form-grid" on:submit=move |ev: leptos::ev::SubmitEvent| { ev.prevent_default(); let (pa, va) = (new_path.get_untracked(), new_value.get_untracked());
                                    leptos::task::spawn_local(async move { match set_profile_param(id(), pa, Some(va)).await { Ok(()) => { toast.ok("Value saved"); data.refetch(); } Err(e) => toast.error(msg(&e)) } }); }>
                                    <div class="field"><label>"Parameter"</label><input class="input mono" list="schema-paths" prop:value=move || new_path.get() on:input=move |e| new_path.set(event_target_value(&e))/>
                                        <datalist id="schema-paths">{v.unit_type.schema.iter().filter(|d| d.flags.is_writable()).map(|d| view! { <option value=d.path.to_string()/> }).collect_view()}</datalist></div>
                                    <div class="field"><label>"Value"</label><input class="input" prop:value=move || new_value.get() on:input=move |e| new_value.set(event_target_value(&e))/></div>
                                    <div class="field" style="justify-content:flex-end"><button class="btn" type="submit"><Icon name="plus"/>"Set"</button></div>
                                </form>
                            </Show>
                            {if p.params.is_empty() { view! { <Empty title="No values"/> }.into_any() } else { view! {
                                <div class="table-wrap"><table class="table cards"><thead><tr><th>"Path"</th><th>"Value"</th><th>"Type"</th><th></th></tr></thead><tbody>
                                {p.params.iter().map(|(pa, va)| { let p2 = pa.to_string(); view! {
                                    <tr><td data-label="Path" class="mono">{pa.to_string()}</td><td data-label="Value" class="mono">{va.value().to_owned()}</td><td data-label="Type">{va.ty().xsd_name()}</td>
                                    <td>{w.then(|| view! { <ConfirmButton label="Remove" title="Remove value?" message=format!("Devices stop receiving {p2} from this profile.") class="sm danger"
                                        on_confirm=move || { let p = p2.clone(); leptos::task::spawn_local(async move { match set_profile_param(id(), p, None).await { Ok(()) => { toast.ok("Removed"); data.refetch(); } Err(e) => toast.error(msg(&e)) } }); }/> })}</td></tr>
                                }}).collect_view()}
                                </tbody></table></div> }.into_any() }}
                        </div>
                        <div class="grid two">
                            <div class="card"><div class="card-head"><h2>"Provisioning rules"</h2><a class="small" href="https://github.com/ferroacs/ferroacs/blob/master/crates/ferroacs-rules/README.md">"Syntax"</a></div>
                                <div class="card-body stack">
                                    <textarea class="input" spellcheck="false" placeholder="rule \"name\" when … set \"Device.X\" = …" prop:value=move || rules.get() on:input=move |e| rules.set(event_target_value(&e)) readonly=!w></textarea>
                                    <Show when=move || rules_err.get().is_some()><div class="toast danger" style="animation:none">{move || rules_err.get()}</div></Show>
                                    <p class="help small muted">"Rules are type-checked against the unit type when saved, so they can never fail during a device session."</p>
                                </div></div>
                            <div class="card"><div class="card-head"><h2>"Service window"</h2></div>
                                <div class="card-body stack"><textarea class="input" spellcheck="false" prop:value=move || window.get() on:input=move |e| window.set(event_target_value(&e)) readonly=!w></textarea>
                                <p class="help small muted">"Windows use the FreeACS syntax, e.g. \"mo-fr:0800-1700\"; frequency is provisionings per week."</p></div></div>
                        </div>
                    </div>
                }
            })}
        </Transition>
    }
}

fn progress(j: &ferroacs_model::api::Job, total: i64) -> impl IntoView + use<> {
    let c = &j.counters;
    #[allow(clippy::cast_precision_loss)]
    let pct = |n: u64| {
        if total > 0 {
            n as f64 / total as f64 * 100.0
        } else {
            0.0
        }
    };
    let running = u64::try_from(j.started_count)
        .unwrap_or(0)
        .saturating_sub(c.processed());
    view! {
        <div class="progress" title=format!("{} ok · {} failed · {} running", c.completed_ok, c.confirmed_failed + c.unconfirmed_failed, running)>
            <span class="ok" style=format!("width:{:.1}%", pct(c.completed_ok))></span>
            <span class="bad" style=format!("width:{:.1}%", pct(c.confirmed_failed + c.unconfirmed_failed))></span>
            <span class="run" style=format!("width:{:.1}%", pct(running))></span>
        </div>
    }
}

#[component]
fn JobsTable(rows: Vec<JobRow>) -> impl IntoView {
    if rows.is_empty() {
        return view! { <div class="card"><Empty title="No jobs" hint="Jobs push configuration, firmware, reboots or kicks to a group."/></div> }.into_any();
    }
    view! {
        <div class="card"><div class="table-wrap"><table class="table cards">
            <thead><tr><th>"Job"</th><th>"Unit type"</th><th>"Kind"</th><th>"Status"</th><th>"Progress"</th><th>"OK / failed"</th></tr></thead>
            <tbody>{rows.into_iter().map(|r| { let j = r.job; let total = j.started_count.max(1); view! {
                <tr><td data-label="Job"><a href=format!("/jobs/{}", j.id)>{j.name.to_string()}</a></td><td data-label="Unit type">{r.unit_type}</td>
                    <td data-label="Kind">{badge("plain", j.kind.as_str())}</td><td data-label="Status">{status_badge(j.status.as_str())}</td>
                    <td data-label="Progress" style="min-width:140px">{progress(&j, total)}</td>
                    <td data-label="OK / failed" class="num">{format!("{} / {}", j.counters.completed_ok, j.counters.confirmed_failed + j.counters.unconfirmed_failed)}</td></tr>
            }}).collect_view()}</tbody>
        </table></div></div>
    }
    .into_any()
}

#[component]
pub fn JobsPage() -> impl IntoView {
    let list = Resource::new(|| (), |()| all_jobs());
    view! {
        <div class="page-head"><div><h1>"Jobs"</h1><div class="sub">"Configuration, firmware rollouts, reboots and kicks"</div></div>
            <div class="actions"><LinkButton href="/jobs/new".into() primary=true><Icon name="plus"/>"New job"</LinkButton></div></div>
        <Transition fallback=|| view! { <div class="card"><Loading/></div> }>{move || view_result(list.get(), |rows| view! { <JobsTable rows=rows/> })}</Transition>
    }
}

#[component]
pub fn JobPage() -> impl IntoView {
    let id = param_i64("id");
    let data = Resource::new(id, get_job);
    let toast = toaster();
    let set = move |s: &'static str| {
        leptos::task::spawn_local(async move {
            match job_status(id(), s.into()).await {
                Ok(()) => {
                    toast.ok(format!("Job {}", s.replace('_', " ")));
                    data.refetch();
                }
                Err(e) => toast.error(msg(&e)),
            }
        });
    };
    view! {
        <Transition fallback=|| view! { <div class="card"><Loading rows=8/></div> }>
            {move || view_result(data.get(), |v: JobView| {
                let j = v.job.clone();
                let st = j.status;
                let w = v.can_write;
                view! {
                    <div class="crumbs"><a href="/jobs">"Jobs"</a></div>
                    <div class="page-head">
                        <div><h1>{j.name.to_string()}</h1><div class="sub row">{badge("plain", j.kind.as_str())}{status_badge(st.as_str())}{j.paused_reason.clone().map(|r| badge("warn", r))}</div></div>
                        <Show when=move || w><div class="actions">
                            <Show when=move || st != ferroacs_model::job::JobStatus::Started && st != ferroacs_model::job::JobStatus::Completed><button class="btn primary" on:click=move |_| set("started")>"Start"</button></Show>
                            <Show when=move || st == ferroacs_model::job::JobStatus::Started><button class="btn" on:click=move |_| set("paused")>"Pause"</button></Show>
                            <button class="btn" on:click=move |_| set("retry_failed")>"Retry failed"</button>
                            <ConfirmButton label="Finish" title="Finish job?" message="A finished job cannot be restarted.".into() class="danger" on_confirm=move || set("completed")/>
                        </div></Show>
                    </div>
                    <div class="stack">
                        <div class="grid stats">
                            <div class="card stat accent"><div class="label">"Group size"</div><div class="value">{thousands(v.group_size)}</div></div>
                            <div class="card stat"><div class="label">"Started"</div><div class="value">{thousands(j.started_count)}</div><div class="hint">{j.stage_limit.map_or_else(|| "no stage limit".into(), |l| format!("stage {} · limit {l}", j.current_stage + 1))}</div></div>
                            <div class="card stat"><div class="label">"Completed OK"</div><div class="value">{j.counters.completed_ok}</div></div>
                            <div class="card stat"><div class="label">"Failed"</div><div class="value">{j.counters.confirmed_failed + j.counters.unconfirmed_failed}</div><div class="hint">{format!("{} unconfirmed", j.counters.unconfirmed_failed)}</div></div>
                        </div>
                        <div class="card"><div class="card-head"><h2>"Progress"</h2><span class="muted small">{format!("stop rules: {}", if j.stop_rules.0.is_empty() { "none".to_owned() } else { j.stop_rules.to_string() })}</span></div>
                            <div class="card-body stack">{progress(&j, v.group_size.max(1))}<StackedBars points=v.series.clone()/></div></div>
                        <div class="card"><div class="card-head"><h2>"Devices"</h2></div>
                            {if v.devices.is_empty() { view! { <Empty title="No device has run this job yet"/> }.into_any() } else { view! {
                                <div class="table-wrap"><table class="table cards"><thead><tr><th>"Device"</th><th>"Status"</th><th>"Runs"</th><th>"Started"</th><th>"Reason"</th></tr></thead><tbody>
                                {v.devices.iter().map(|d| { let id = d.device_id.to_string(); view! { <tr><td data-label="Device" class="mono"><a href=format!("/devices/{}", js_escape(&id))>{id.clone()}</a></td>
                                    <td data-label="Status">{status_badge(d.status.as_str())}</td><td data-label="Runs" class="num">{d.runs}</td>
                                    <td data-label="Started">{fmt_time(d.started_at)}</td><td data-label="Reason" class="wrap small">{d.reason.clone().unwrap_or_default()}</td></tr> }}).collect_view()}
                                </tbody></table></div> }.into_any() }}</div>
                    </div>
                }
            })}
        </Transition>
    }
}

/// Job wizard, including the firmware upgrade wizard (FreeACS `upgrade` page, UI-09).
#[component]
pub fn NewJobPage() -> impl IntoView {
    let q = use_query_map();
    let types = Resource::new(|| (), |()| unit_types());
    let ut = RwSignal::new(
        q.get_untracked()
            .get("unit_type")
            .and_then(|v| v.parse::<i64>().ok()),
    );
    let detail = Resource::new(
        move || ut.get(),
        |u| async move {
            match u {
                Some(u) => get_unit_type(u).await.map(Some),
                None => Ok(None),
            }
        },
    );
    let name = RwSignal::new(String::new());
    let kind = RwSignal::new("software".to_owned());
    let group = RwSignal::new(None::<i64>);
    let file = RwSignal::new(None::<i64>);
    let canary = RwSignal::new(String::from("5"));
    let soak = RwSignal::new(String::from("3600"));
    let rules = RwSignal::new(String::from("a10/100"));
    let values = RwSignal::new(Vec::<EditRow>::new());
    let toast = toaster();
    let nav = use_navigate();
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(u) = ut.get_untracked() else {
            toast.error("Choose a unit type");
            return;
        };
        let Some(g) = group.get_untracked() else {
            toast.error("Choose a target group");
            return;
        };
        let k = kind.get_untracked();
        let mut stages = Vec::new();
        if let Ok(c) = canary.get_untracked().trim().parse::<u8>()
            && c > 0
            && c < 100
        {
            let s: u32 = soak.get_untracked().trim().parse().unwrap_or(3600);
            stages
                .push(serde_json::json!({"cap": {"kind": "percent", "value": c}, "soak_secs": s}));
            stages.push(
                serde_json::json!({"cap": {"kind": "percent", "value": 100}, "soak_secs": 0}),
            );
        }
        let p = if k == "config" {
            let Some(Ok(Some(d))) = detail.get_untracked() else {
                toast.error("Unit type not loaded yet");
                return;
            };
            match build_values(&values.get_untracked(), &d.unit_type.schema) {
                Ok(v) => serde_json::to_value(v).unwrap_or_default(),
                Err(e) => {
                    toast.error(e);
                    return;
                }
            }
        } else {
            serde_json::json!({})
        };
        let input = serde_json::json!({
            "name": name.get_untracked(), "description": "", "group_id": g, "kind": k, "class": null,
            "file_id": file.get_untracked(), "params": p,
            "stop_rules": rules.get_untracked(), "unconfirmed_timeout_secs": 3600, "depends_on": null,
            "repeat_count": null, "repeat_interval_secs": null, "stages": stages,
        });
        let nav = nav.clone();
        leptos::task::spawn_local(async move {
            match create_job(u, input.to_string()).await {
                Ok(id) => {
                    toast.ok("Job created (ready). Start it when you are ready.");
                    nav(&format!("/jobs/{id}"), Default::default());
                }
                Err(e) => toast.error(msg(&e)),
            }
        });
    };
    view! {
        <div class="crumbs"><a href="/jobs">"Jobs"</a></div>
        <div class="page-head"><div><h1>"New job"</h1><div class="sub">"Staged rollouts start with a canary percentage and widen after the soak time"</div></div></div>
        <form class="card card-body stack" on:submit=submit>
            <div class="form-grid">
                <div class="field"><label>"Unit type"</label><select class="input" on:change=move |e| ut.set(event_target_value(&e).parse().ok())>
                    <option value="">"Choose…"</option>
                    <Transition>{move || types.get().and_then(Result::ok).map(|ts| ts.into_iter().map(|t| { let i = t.unit_type.id.get(); view! {
                        <option value=i.to_string() selected=move || ut.get() == Some(i)>{t.unit_type.name.to_string()}</option> }}).collect_view())}</Transition></select></div>
                <div class="field"><label>"Name"</label><input class="input" required prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></div>
                <div class="field"><label>"Kind"</label><select class="input" on:change=move |e| kind.set(event_target_value(&e))>
                    <option value="software">"Firmware upgrade"</option><option value="config">"Configuration"</option><option value="restart">"Reboot"</option>
                    <option value="reset">"Factory reset"</option><option value="kick">"Connection request (kick)"</option><option value="vendor_config">"Vendor config file"</option></select></div>
            </div>
            <Transition fallback=|| view! { <Loading rows=2/> }>{move || detail.get().and_then(Result::ok).flatten().map(|d| view! {
                <div class="form-grid">
                    <div class="field"><label>"Target group"</label><select class="input" on:change=move |e| group.set(event_target_value(&e).parse().ok())>
                        <option value="">"Choose…"</option>{d.groups.iter().map(|g| view! { <option value=g.id.get().to_string()>{g.name.to_string()}</option> }).collect_view()}</select>
                        <span class="help">"Create groups on the unit type page."</span></div>
                    <Show when=move || kind.get() == "software" || kind.get() == "vendor_config">
                        <div class="field"><label>"File"</label><select class="input" on:change=move |e| file.set(event_target_value(&e).parse().ok())>
                            <option value="">"Choose…"</option>{d.files.iter().map(|f| view! { <option value=f.id.get().to_string()>{format!("{} {}", f.name, f.version.as_ref().map(ToString::to_string).unwrap_or_default())}</option> }).collect_view()}</select></div>
                    </Show>
                </div>
            })}</Transition>
            <Show when=move || kind.get() == "config">
                <div class="field"><label>"Values to set"</label>
                    <Transition>{move || detail.get().and_then(Result::ok).flatten().map(|d| view! { <ValuesEditor rows=values schema=d.unit_type.schema.clone()/> })}</Transition>
                    <span class="help">"Checked against the unit type: the parameter must exist, be writable, and the value must match its type."</span></div>
            </Show>
            <div class="form-grid">
                <div class="field"><label>"Canary stage (% of group)"</label><input class="input" type="number" min="0" max="99" prop:value=move || canary.get() on:input=move |e| canary.set(event_target_value(&e))/>
                    <span class="help">"0 = everyone at once"</span></div>
                <div class="field"><label>"Soak time (seconds)"</label><input class="input" type="number" min="0" prop:value=move || soak.get() on:input=move |e| soak.set(event_target_value(&e))/></div>
                <div class="field"><label>"Stop rules"</label><input class="input mono" prop:value=move || rules.get() on:input=move |e| rules.set(event_target_value(&e))/>
                    <span class="help">"e.g. a10/100 = pause after 10 failures in the last 100"</span></div>
            </div>
            <div class="row"><button class="btn primary right" type="submit">"Create job"</button></div>
        </form>
    }
}

#[component]
pub fn SyslogPage() -> impl IntoView {
    let types = Resource::new(|| (), |()| unit_types());
    let ut = RwSignal::new(None::<i64>);
    let contains = RwSignal::new(String::new());
    let sev = RwSignal::new(None::<i16>);
    let rows = Resource::new(
        move || (contains.get(), sev.get(), ut.get()),
        |(c, s, u)| syslog_search(c, s, u),
    );
    view! {
        <div class="page-head"><div><h1>"Syslog"</h1><div class="sub">"Messages from devices, newest first"</div></div></div>
        <div class="card card-body row" style="margin-bottom:var(--space-4)">
            <input class="input" style="max-width:320px" type="search" placeholder="Message contains…" prop:value=move || contains.get() on:input=move |e| contains.set(event_target_value(&e))/>
            <select class="input" style="max-width:200px" on:change=move |e| ut.set(event_target_value(&e).parse().ok())>
                <option value="">"All unit types"</option>
                <Transition>{move || types.get().and_then(Result::ok).map(|ts| ts.into_iter().map(|t| view! { <option value=t.unit_type.id.get().to_string()>{t.unit_type.name.to_string()}</option> }).collect_view())}</Transition>
            </select>
            <select class="input" style="max-width:180px" on:change=move |e| sev.set(event_target_value(&e).parse().ok())>
                <option value="">"Any severity"</option><option value="3">"Errors and worse"</option><option value="4">"Warnings and worse"</option><option value="6">"Info and worse"</option>
            </select>
        </div>
        <Transition fallback=|| view! { <div class="card"><Loading rows=8/></div> }>{move || view_result(rows.get(), |r| view! { <SyslogTable rows=r/> })}</Transition>
    }
}

#[component]
pub fn UsersPage() -> impl IntoView {
    let list = Resource::new(|| (), |()| users());
    let types = Resource::new(|| (), |()| unit_types());
    let (uname, pass, role) = (
        RwSignal::new(String::new()),
        RwSignal::new(String::new()),
        RwSignal::new("operator".to_owned()),
    );
    let (provider, subject) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let toast = toaster();
    view! {
        <div class="page-head"><div><h1>"Users & permissions"</h1><div class="sub">"Admins see everything; others only the unit types (and profiles) granted to them"</div></div></div>
        <form class="card card-body form-grid" style="margin-bottom:var(--space-4)" on:submit=move |ev: leptos::ev::SubmitEvent| { ev.prevent_default();
            let (u, p, r) = (uname.get_untracked(), pass.get_untracked(), role.get_untracked());
            let s = subject.get_untracked().trim().to_owned();
            let providers = list.get_untracked().and_then(Result::ok).map(|l| l.providers).unwrap_or_default();
            let pr = chosen_provider(provider, &providers);
            leptos::task::spawn_local(async move { match create_user(u, p, r, pr, s).await { Ok(()) => { toast.ok("User created"); for field in [uname, pass, subject] { field.set(String::new()); } list.refetch(); } Err(e) => toast.error(msg(&e)) } }); }>
            <div class="field"><label>"Username"</label><input class="input" prop:value=move || uname.get() on:input=move |e| uname.set(event_target_value(&e))/></div>
            <Transition>
                {move || list.get().and_then(Result::ok).filter(|l| l.passwords).map(|_| view! {
                    <div class="field"><label for="new-password">"Password"</label><input id="new-password" class="input" type="password" prop:value=move || pass.get() on:input=move |e| pass.set(event_target_value(&e))/></div>
                })}
            </Transition>
            <div class="field"><label>"Role"</label><select class="input" on:change=move |e| role.set(event_target_value(&e))>
                <option value="operator">"Operator"</option><option value="read_only">"Read-only"</option><option value="admin">"Admin"</option></select></div>
            <Transition>
                {move || list.get().and_then(Result::ok).filter(|l| !l.providers.is_empty()).map(|l| view! {
                    <div class="field"><label for="new-provider">"Identity provider"</label>
                        <select id="new-provider" class="input" on:change=move |e| provider.set(event_target_value(&e))>
                            {provider_options(l.providers, &provider.get_untracked())}</select></div>
                    <div class="field"><label for="new-subject">"OIDC subject (optional)"</label>
                        <input id="new-subject" class="input" prop:value=move || subject.get() on:input=move |e| subject.set(event_target_value(&e))/></div>
                })}
            </Transition>
            <div class="field" style="justify-content:flex-end"><button class="btn primary" type="submit"><Icon name="plus"/>"Add user"</button></div>
        </form>
        <Transition fallback=|| view! { <div class="card"><Loading/></div> }>
            {move || view_result(list.get(), |UserList { providers, users: rows, .. }| {
                // The column also shows links left over from providers that are gone.
                let identities = !providers.is_empty() || rows.iter().any(|r| r.identity.is_some());
                let ts: Vec<(i64, String)> = types.get().and_then(Result::ok).unwrap_or_default().into_iter().map(|t| (t.unit_type.id.get(), t.unit_type.name.to_string())).collect();
                view! { <div class="card"><div class="table-wrap"><table class="table cards">
                    <thead><tr><th>"User"</th><th>"Role"</th><th>"Unit types"</th>{identities.then(|| view! { <th>"Identity provider"</th> })}<th></th></tr></thead>
                    <tbody>{rows.into_iter().map(|r| { let uid = r.user.id.get(); view! {
                        <tr><td data-label="User"><a href=format!("/users/{uid}")>{r.user.username.to_string()}</a></td><td data-label="Role">{badge(if r.user.role == ferroacs_model::api::Role::Admin { "primary" } else { "" }, r.user.role.as_str())}</td>
                            <td data-label="Unit types" class="wrap">
                                <ScopesCell user=uid scopes=r.scopes.clone() managed=r.scopes_managed unit_types=ts.clone() on_change=move || list.refetch()/></td>
                            {identities.then(|| view! { <td data-label="Identity provider" class="wrap">
                                <IdentityCell user=uid identity=r.identity.clone() providers=providers.clone() on_change=move || list.refetch()/></td> })}
                            <td><ConfirmButton label="Delete" title="Delete user?" message=format!("{} loses access immediately.", r.user.username) class="sm danger"
                                on_confirm=move || leptos::task::spawn_local(async move { match delete_user(uid).await { Ok(()) => { toast.ok("Deleted"); list.refetch(); } Err(e) => toast.error(msg(&e)) } })/></td></tr>
                    }}).collect_view()}</tbody></table></div></div> }
            })}
        </Transition>
    }
}

/// A user's unit type grants, with controls to add and remove them.
#[component]
fn ScopesCell(
    user: i64,
    scopes: Vec<(i64, i64, Option<i64>)>,
    /// Shown, but not to be changed: the identity provider decides them.
    managed: bool,
    unit_types: Vec<(i64, String)>,
    on_change: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let toast = toaster();
    let name_of = |id: i64| {
        unit_types
            .iter()
            .find(|(i, _)| *i == id)
            .map_or(id.to_string(), |(_, n)| n.clone())
    };
    let label = move |u: i64, p: Option<i64>| {
        let profile = p.map(|p| format!(" / profile {p}")).unwrap_or_default();
        format!("{}{profile}", name_of(u))
    };
    if managed {
        return view! {
            <div class="row">{scopes.into_iter().map(|(_, u, p)| view! { <span class="badge plain">{label(u, p)}</span> }).collect_view()}
                <span class="small">"Managed by the identity provider"</span></div>
        }
        .into_any();
    }
    view! {
        <div class="row">{scopes.iter().map(|(pid, u, p)| { let pid = *pid; view! { <span class="badge plain">{label(*u, *p)}
            <a href="#" on:click=move |e| { e.prevent_default(); leptos::task::spawn_local(async move { if let Err(e) = revoke(pid).await { toast.error(msg(&e)); } on_change(); }); }>" ×"</a></span> }}).collect_view()}
        <select class="input" style="max-width:180px" on:change=move |e| { if let Ok(u) = event_target_value(&e).parse::<i64>() {
            leptos::task::spawn_local(async move { match grant(user, u, None).await { Ok(()) => { toast.ok("Granted"); on_change(); } Err(e) => toast.error(msg(&e)) } }); } }>
            <option>"Grant…"</option>{unit_types.iter().map(|(i, n)| view! { <option value=i.to_string()>{n.clone()}</option> }).collect_view()}</select></div>
    }
    .into_any()
}

#[component]
pub fn UserPage() -> impl IntoView {
    let id = param_i64("id");
    let data = Resource::new(id, user_detail);
    let types = Resource::new(|| (), |()| unit_types());
    let sessions = Resource::new(id, user_sessions);
    let tokens = Resource::new(id, user_tokens);
    let toast = toaster();
    let navigate = use_navigate();
    view! {
        <Transition fallback=|| view! { <div class="card"><Loading rows=6/></div> }>
            {move || { let navigate = navigate.clone(); view_result(data.get(), move |UserView { providers, row }: UserView| {
                let ts: Vec<(i64, String)> = types.get().and_then(Result::ok).unwrap_or_default().into_iter().map(|t| (t.unit_type.id.get(), t.unit_type.name.to_string())).collect();
                let uid = row.user.id.get();
                let admin = row.user.role == ferroacs_model::api::Role::Admin;
                let unlinkable = providers.is_empty() && row.identity.is_none();
                let unlinked = row.identity.is_none();
                view! {
                    <div class="crumbs"><a href="/users">"Users"</a></div>
                    <div class="page-head">
                        <div><h1>{row.user.username.to_string()}</h1>
                            <div class="sub row">{badge(if admin { "primary" } else { "" }, row.user.role.as_str())}<span>{row.user.full_name.clone()}</span></div></div>
                        <div class="actions"><ConfirmButton label="Revoke all access" title="Revoke all access?" message=format!("Every session of {} is signed out and every API token deleted. They can still sign in again.", row.user.username) class="danger"
                            on_confirm=move || leptos::task::spawn_local(async move { match revoke_access(uid).await { Ok(true) => to_login(), Ok(false) => { toast.ok("Access revoked"); sessions.refetch(); tokens.refetch(); } Err(e) => toast.error(msg(&e)) } })/>
                        <ConfirmButton label="Delete" title="Delete user?" message=format!("{} loses access immediately.", row.user.username) class="danger"
                            on_confirm=move || { let navigate = navigate.clone(); leptos::task::spawn_local(async move { match delete_user(uid).await { Ok(()) => { toast.ok("Deleted"); navigate("/users", Default::default()); } Err(e) => toast.error(msg(&e)) } }) }/></div>
                    </div>
                    <div class="card card-body stack" style="margin-bottom:var(--space-4)">
                        <h2>"Identity provider"</h2>
                        {if unlinkable { view! { <p class="small">"No identity provider is configured."</p> }.into_any() } else { view! {
                            {unlinked.then(|| view! { <p class="small">"Not linked to an identity."</p> })}
                            <IdentityCell user=uid identity=row.identity.clone() providers=providers on_change=move || { data.refetch(); sessions.refetch(); tokens.refetch(); }/> }.into_any() }}
                    </div>
                    <div class="card card-body stack" style="margin-bottom:var(--space-4)">
                        <h2>"Unit types"</h2>
                        {admin.then(|| view! { <p class="small">"Admins see everything, whatever is granted here."</p> })}
                        <ScopesCell user=uid scopes=row.scopes managed=row.scopes_managed unit_types=ts on_change=move || data.refetch()/>
                    </div>
                    <div class="card card-body stack" style="margin-bottom:var(--space-4)">
                        <h2>"Sessions"</h2>
                        <Transition fallback=|| view! { <Loading rows=2/> }>
                            {move || view_result(sessions.get(), move |rows| view! { <SessionsTable user=uid rows=rows on_change=move || sessions.refetch()/> })}
                        </Transition>
                    </div>
                    <div class="card card-body stack">
                        <h2>"API tokens"</h2>
                        <Transition fallback=|| view! { <Loading rows=2/> }>
                            {move || view_result(tokens.get(), move |rows| view! { <TokensTable user=uid rows=rows on_change=move || tokens.refetch()/> })}
                        </Transition>
                    </div>
                }
            }) }}
        </Transition>
    }
}

/// A user's UI sessions, with controls to end them.
#[component]
fn SessionsTable(
    user: i64,
    rows: Vec<SessionRow>,
    on_change: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let toast = toaster();
    // What to do after revoking: `true` means the viewer's own session ended.
    let done = move |result: Result<bool, ServerFnError>| match result {
        Ok(true) => to_login(),
        Ok(false) => {
            toast.ok("Revoked");
            on_change();
        }
        Err(e) => toast.error(msg(&e)),
    };
    if rows.is_empty() {
        return view! { <p class="small">"No active sessions."</p> }.into_any();
    }
    let own = rows.iter().any(|r| r.current);
    let all = if own {
        "Every session of this user is signed out, including yours. API tokens keep working."
    } else {
        "Every session of this user is signed out. API tokens keep working."
    };
    view! {
        <div class="table-wrap"><table class="table cards">
            <thead><tr><th>"Signed in"</th><th>"Last seen"</th><th>"Expires"</th><th>"IdP session"</th><th></th></tr></thead>
            <tbody>{rows.into_iter().map(|SessionRow { session: s, current }| {
                let id_hash = StoredValue::new(s.id_hash);
                let message = if current { "This is your own session: you will be signed out." } else { "Whoever uses this session is signed out." };
                view! { <tr>
                    <td data-label="Signed in">{fmt_time(s.created_at)}" "{current.then(|| badge("primary", "this session"))}</td>
                    <td data-label="Last seen">{ago(s.last_seen_at)}</td>
                    <td data-label="Expires">{fmt_time(s.expires_at)}</td>
                    <td data-label="IdP session" class="wrap"><span class="small mono">{s.oidc_sid.unwrap_or_else(|| "-".into())}</span></td>
                    <td><ConfirmButton label="Revoke" title="Revoke session?" message=message.to_owned() class="sm danger"
                        on_confirm=move || { let id = id_hash.get_value(); leptos::task::spawn_local(async move { done(revoke_session(user, id).await) }) }/></td>
                </tr> }
            }).collect_view()}</tbody>
        </table></div>
        <div class="row"><ConfirmButton label="Revoke all" title="Revoke all sessions?" message=all.to_owned() class="sm danger"
            on_confirm=move || leptos::task::spawn_local(async move { done(revoke_sessions(user).await) })/></div>
    }
    .into_any()
}

/// A user's API tokens, with controls to delete them.
#[component]
fn TokensTable(
    user: i64,
    rows: Vec<Token>,
    on_change: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let toast = toaster();
    let done = move |result: Result<(), ServerFnError>| match result {
        Ok(()) => {
            toast.ok("Revoked");
            on_change();
        }
        Err(e) => toast.error(msg(&e)),
    };
    if rows.is_empty() {
        return view! { <p class="small">"No API tokens."</p> }.into_any();
    }
    view! {
        <div class="table-wrap"><table class="table cards">
            <thead><tr><th>"Name"</th><th>"Created"</th><th>"Last used"</th><th>"Expires"</th><th></th></tr></thead>
            <tbody>{rows.into_iter().map(|t| {
                let id = t.id;
                // A password login goes by what it is: its name says no more.
                let (name, message) = if t.password_login {
                    let message = "Whoever signed in this way is signed out.".to_owned();
                    (badge("", "password login").into_any(), message)
                } else {
                    let message = format!("Whatever uses the token {} is refused from now on.", t.name);
                    (t.name.into_any(), message)
                };
                view! { <tr>
                    <td data-label="Name" class="wrap">{name}</td>
                    <td data-label="Created">{fmt_time(t.created_at)}</td>
                    <td data-label="Last used">{ago(t.last_used_at)}</td>
                    <td data-label="Expires">{t.expires_at.map_or_else(|| "never".into(), fmt_time)}</td>
                    <td><ConfirmButton label="Revoke" title="Revoke token?" message=message class="sm danger"
                        on_confirm=move || leptos::task::spawn_local(async move { done(revoke_token(user, id).await) })/></td>
                </tr> }
            }).collect_view()}</tbody>
        </table></div>
        <div class="row"><ConfirmButton label="Revoke all" title="Revoke all tokens?" message="Every API token of this user is deleted, including those of password logins.".to_owned() class="sm danger"
            on_confirm=move || leptos::task::spawn_local(async move { done(revoke_tokens(user).await) })/></div>
    }
    .into_any()
}

/// Reloads onto the sign-in page, for when an action ended the viewer's own session.
fn to_login() {
    #[cfg(feature = "hydrate")]
    if let Some(w) = web_sys::window() {
        let _ = w.location().set_href("/login");
    }
}

/// The chosen provider id, defaulting to the first one (what the select shows).
fn chosen_provider(chosen: RwSignal<String>, providers: &[(String, String)]) -> String {
    let chosen = chosen.get_untracked();
    if chosen.is_empty() {
        providers
            .first()
            .map(|(id, _)| id.clone())
            .unwrap_or_default()
    } else {
        chosen
    }
}

fn provider_options(providers: Vec<(String, String)>, chosen: &str) -> impl IntoView + use<> {
    providers
        .into_iter()
        .map(|(id, name)| {
            let selected = id == chosen;
            view! { <option value=id selected=selected>{name}</option> }
        })
        .collect_view()
}

/// Shows a user's linked identity, and links or unlinks it.
#[component]
fn IdentityCell(
    user: i64,
    identity: Option<LinkedIdentity>,
    providers: Vec<(String, String)>,
    on_change: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let open = RwSignal::new(false);
    // Relinking starts from the current provider, so changing only the subject keeps it.
    let current = identity.as_ref().and_then(|i| i.provider_id.clone());
    let (provider, subject) = (
        RwSignal::new(current.unwrap_or_default()),
        RwSignal::new(String::new()),
    );
    let toast = toaster();
    let providers = StoredValue::new(providers);
    let linked = identity.is_some();
    let can_link = !providers.with_value(Vec::is_empty);
    view! {
        <div class="row">
            {identity.map(|i| view! { <span class="badge plain" title=format!("Subject {}", i.subject)>{i.provider.clone()}</span> <span class="small mono">{i.subject.clone()}</span>
                <ConfirmButton label="Unlink" title="Unlink identity?" message="This user will no longer be matched to the identity at the provider. All their sessions and API tokens are deleted.".to_owned() class="sm ghost"
                    on_confirm=move || leptos::task::spawn_local(async move { match unlink_identity(user).await { Ok(true) => to_login(), Ok(false) => { toast.ok("Unlinked"); on_change(); } Err(e) => toast.error(msg(&e)) } })/> })}
            {can_link.then(|| view! { <button class="btn sm ghost" type="button" aria-expanded=move || open.get().to_string() on:click=move |_| open.update(|o| *o = !*o)>{if linked { "Relink" } else { "Link" }}</button> })}
            <Show when=move || open.get()>
                <form class="row" on:submit=move |ev: leptos::ev::SubmitEvent| { ev.prevent_default();
                    let p = providers.with_value(|p| chosen_provider(provider, p));
                    let s = subject.get_untracked().trim().to_owned();
                    leptos::task::spawn_local(async move { match link_identity(user, p, s).await { Ok(true) => to_login(), Ok(false) => { toast.ok("Linked"); on_change(); } Err(e) => toast.error(msg(&e)) } }); }>
                    <select class="input" style="max-width:180px" aria-label="Identity provider" on:change=move |e| provider.set(event_target_value(&e))>
                        {provider_options(providers.get_value(), &provider.get_untracked())}</select>
                    <input class="input" style="max-width:220px" aria-label="OIDC subject" placeholder="OIDC subject" required prop:value=move || subject.get() on:input=move |e| subject.set(event_target_value(&e))/>
                    <button class="btn sm primary" type="submit">"Save"</button>
                    {linked.then(|| view! { <span class="small">"A new identity deletes this user's sessions and API tokens."</span> })}
                </form>
            </Show>
        </div>
    }
}

#[component]
pub fn ClusterPage() -> impl IntoView {
    let list = Resource::new(|| (), |()| nodes());
    view! {
        <div class="page-head"><div><h1>"Cluster"</h1><div class="sub">"Server nodes sharing this database"</div></div>
            <div class="actions"><button class="btn" on:click=move |_| list.refetch()><Icon name="refresh"/>"Refresh"</button></div></div>
        <Transition fallback=|| view! { <div class="card"><Loading/></div> }>
            {move || view_result(list.get(), |rows: Vec<ferroacs_model::api::NodeInfo>| if rows.is_empty() { view! { <div class="card"><Empty title="No node heartbeats yet"/></div> }.into_any() } else { view! {
                <div class="card"><div class="table-wrap"><table class="table cards"><thead><tr><th>"Node"</th><th>"Host"</th><th>"Version"</th><th>"Up since"</th><th>"Heartbeat"</th></tr></thead><tbody>
                {rows.into_iter().map(|n| { let fresh = time::OffsetDateTime::now_utc() - n.heartbeat_at < time::Duration::minutes(1); view! {
                    <tr><td data-label="Node" class="mono">{n.node_id}</td><td data-label="Host">{n.hostname}</td><td data-label="Version">{n.version}</td>
                    <td data-label="Up since">{fmt_time(n.started_at)}</td><td data-label="Heartbeat">{badge(if fresh { "ok" } else { "warn" }, ago(Some(n.heartbeat_at)))}</td></tr> }}).collect_view()}
                </tbody></table></div></div> }.into_any() })}
        </Transition>
    }
}
