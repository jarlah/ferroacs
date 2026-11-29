//! Shared UI components: shell, toasts, confirm dialog, states, badges, charts, icons.

use std::collections::BTreeMap;

use ferroacs_model::api::{Count, SeriesPoint, User};
use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::use_navigate;

// ---- icons ------------------------------------------------------------------------------------

/// Inline SVG icons (stroke style, 24×24).
#[component]
pub fn Icon(name: &'static str) -> impl IntoView {
    let d = match name {
        "home" => "M3 10.5 12 3l9 7.5V21h-6v-6H9v6H3z",
        "devices" => "M4 5h16v10H4zM8 19h8M12 15v4",
        "types" => "M4 6h16M4 12h16M4 18h10",
        "jobs" => "M5 12l4 4L19 6",
        "logs" => "M5 4h14v16H5zM8 8h8M8 12h8M8 16h5",
        "reports" => "M4 20V10M10 20V4M16 20v-8M22 20H2",
        "users" => "M16 11a4 4 0 1 0-8 0 4 4 0 0 0 8 0zM4 21a8 8 0 0 1 16 0",
        "cluster" => "M12 3v6M5 21v-6h14v6M12 9a3 3 0 1 0 0 0zM5 15v-2h14v2",
        "search" => "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM21 21l-4.3-4.3",
        "menu" => "M4 6h16M4 12h16M4 18h16",
        "collapse" => "M15 6l-6 6 6 6",
        "sun" => {
            "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"
        }
        "moon" => "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",
        "logout" => "M9 21H5V3h4M16 17l5-5-5-5M21 12H9",
        "plus" => "M12 5v14M5 12h14",
        "x" => "M18 6 6 18M6 6l12 12",
        "zap" => "M13 2 3 14h9l-1 8 10-12h-9z",
        "refresh" => "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
        "alert" => {
            "M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"
        }
        "inbox" => "M22 12h-6l-2 3h-4l-2-3H2M5.5 5h13L22 12v7H2v-7z",
        "file" => "M14 3H6v18h12V7zM14 3v4h4",
        _ => "M12 12h.01",
    };
    view! {
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d=d/>
        </svg>
    }
}

// ---- toasts ----------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Ok,
    Info,
    Danger,
}

#[derive(Clone, Debug)]
struct ToastMsg {
    id: u64,
    tone: Tone,
    text: String,
}

#[derive(Clone, Copy)]
pub struct Toaster {
    items: RwSignal<Vec<ToastMsg>>,
    next: StoredValue<u64>,
}

impl Toaster {
    pub fn show(&self, tone: Tone, text: impl Into<String>) {
        let id = self.next.get_value();
        self.next.set_value(id + 1);
        self.items.update(|v| {
            v.push(ToastMsg {
                id,
                tone,
                text: text.into(),
            });
        });
        let items = self.items;
        set_timeout(
            move || items.update(|v| v.retain(|t| t.id != id)),
            std::time::Duration::from_secs(5),
        );
    }
    pub fn ok(&self, t: impl Into<String>) {
        self.show(Tone::Ok, t);
    }
    pub fn error(&self, t: impl Into<String>) {
        self.show(Tone::Danger, t);
    }
}

pub fn toaster() -> Toaster {
    expect_context::<Toaster>()
}

/// Strips the server-fn error prefix for display.
pub fn msg(e: &ServerFnError) -> String {
    let s = e.to_string();
    s.split_once(": ").map_or(s.clone(), |(_, r)| r.to_owned())
}

#[component]
pub fn Toasts() -> impl IntoView {
    let t = Toaster {
        items: RwSignal::new(Vec::new()),
        next: StoredValue::new(1),
    };
    provide_context(t);
    view! {
        <div class="toasts" role="status" aria-live="polite">
            <For each=move || t.items.get() key=|m| m.id let:m>
                <div class="toast" class:ok=m.tone == Tone::Ok class:danger=m.tone == Tone::Danger>{m.text}</div>
            </For>
        </div>
    }
}

// ---- confirm dialog --------------------------------------------------------------------------

/// A button that asks for confirmation before running a destructive action.
#[component]
pub fn ConfirmButton(
    label: &'static str,
    title: &'static str,
    message: String,
    #[prop(optional)] class: &'static str,
    on_confirm: impl Fn() + Send + Sync + 'static,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let on_confirm = StoredValue::new(on_confirm);
    let message = StoredValue::new(message);
    view! {
        <button class=format!("btn {class}") on:click=move |_| open.set(true)>{label}</button>
        <Show when=move || open.get()>
            <div class="dialog-backdrop" on:click=move |_| open.set(false)>
                <div class="dialog" role="alertdialog" aria-modal="true" on:click=|e| e.stop_propagation()>
                    <h2>{title}</h2>
                    <p>{move || message.get_value()}</p>
                    <div class="row">
                        <button class="btn ghost" on:click=move |_| open.set(false)>"Cancel"</button>
                        <button class="btn danger solid" on:click=move |_| { open.set(false); on_confirm.with_value(|f| f()); }>{label}</button>
                    </div>
                </div>
            </div>
        </Show>
    }
}

// ---- states ----------------------------------------------------------------------------------

#[component]
pub fn Loading(#[prop(default = 4)] rows: usize) -> impl IntoView {
    view! {
        <div class="card-body" aria-busy="true">
            {(0..rows).map(|i| view! { <div class="skeleton" style=format!("width:{}%", 92 - (i * 13) % 40)></div> }).collect_view()}
        </div>
    }
}

#[component]
pub fn Empty(title: &'static str, #[prop(optional)] hint: &'static str) -> impl IntoView {
    view! {
        <div class="state">
            <div class="icon"><Icon name="inbox"/></div>
            <h3>{title}</h3>
            <p class="small">{hint}</p>
        </div>
    }
}

#[component]
pub fn ErrorState(error: ServerFnError) -> impl IntoView {
    let unauth = error.to_string().contains("unauthenticated");
    if unauth {
        let nav = use_navigate();
        request_animation_frame(move || nav("/login", Default::default()));
    }
    view! {
        <div class="state error">
            <div class="icon"><Icon name="alert"/></div>
            <h3>{if unauth { "Please sign in" } else { "Something went wrong" }}</h3>
            <p class="small">{msg(&error)}</p>
        </div>
    }
}

/// Renders a resource result with loading and error states.
pub fn view_result<T: Clone + Send + Sync + 'static, V: IntoView + 'static>(
    r: Option<Result<T, ServerFnError>>,
    f: impl FnOnce(T) -> V,
) -> AnyView {
    match r {
        None => view! { <Loading/> }.into_any(),
        Some(Err(e)) => view! { <ErrorState error=e/> }.into_any(),
        Some(Ok(v)) => f(v).into_any(),
    }
}

// ---- badges & formatting ----------------------------------------------------------------------

pub fn badge(kind: &str, text: impl Into<String>) -> impl IntoView {
    view! { <span class=format!("badge {kind}")>{text.into()}</span> }
}

pub fn status_badge(s: &str) -> impl IntoView {
    let kind = match s {
        "started" | "configured" | "job_started" | "action_started" => "primary",
        "completed" | "completed_ok" | "up_to_date" | "ok" => "ok",
        "paused" | "deferred" | "unconfirmed_failed" | "read" => "warn",
        "confirmed_failed" | "error" | "stopped" => "danger",
        _ => "",
    };
    badge(kind, s.replace('_', " "))
}

pub fn severity_badge(sev: i16) -> impl IntoView {
    let (k, t) = match sev {
        0..=2 => ("danger", "critical"),
        3 => ("danger", "error"),
        4 => ("warn", "warning"),
        5 => ("info", "notice"),
        6 => ("", "info"),
        _ => ("", "debug"),
    };
    badge(k, t)
}

pub fn ago(t: Option<time::OffsetDateTime>) -> String {
    let Some(t) = t else { return "never".into() };
    let secs = (time::OffsetDateTime::now_utc() - t).whole_seconds();
    match secs {
        s if s < 0 => "in the future".into(),
        s if s < 60 => format!("{s}s ago"),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86_400),
    }
}

pub fn fmt_time(t: time::OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute()
    )
}

pub fn thousands(n: i64) -> String {
    let s = n.abs().to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

// ---- charts ----------------------------------------------------------------------------------

const PALETTE: [&str; 6] = [
    "var(--chart-1)",
    "var(--chart-2)",
    "var(--chart-3)",
    "var(--chart-4)",
    "var(--chart-5)",
    "var(--chart-6)",
];

fn color_for(key: &str, keys: &[String]) -> &'static str {
    match key {
        "up_to_date" | "completed_ok" | "6" | "7" => "var(--chart-2)",
        "configured" | "started" | "5" => "var(--chart-1)",
        "job_started" | "action_started" => "var(--chart-6)",
        "deferred" | "unconfirmed_failed" | "4" => "var(--chart-3)",
        "error" | "confirmed_failed" | "0" | "1" | "2" | "3" => "var(--chart-4)",
        _ => PALETTE[keys.iter().position(|k| k == key).unwrap_or(0) % PALETTE.len()],
    }
}

/// Stacked bar chart of hourly series. Empty hours are filled in, so `slots` bars always cover
/// the window ending at the latest bucket; axis labels are HTML so they never stretch.
#[component]
pub fn StackedBars(
    points: Vec<SeriesPoint>,
    #[prop(optional)] label: Option<fn(&str) -> String>,
    #[prop(default = 24)] slots: usize,
) -> impl IntoView {
    let mut buckets: BTreeMap<time::OffsetDateTime, BTreeMap<String, i64>> = BTreeMap::new();
    let mut keys: Vec<String> = Vec::new();
    for p in &points {
        *buckets
            .entry(p.bucket)
            .or_default()
            .entry(p.key.clone())
            .or_default() += p.value;
        if !keys.contains(&p.key) {
            keys.push(p.key.clone());
        }
    }
    keys.sort();
    let Some(last) = buckets.keys().next_back().copied() else {
        return view! { <Empty title="No data yet" hint="Data appears as devices connect."/> }
            .into_any();
    };
    let slots = slots.clamp(1, 720);
    let times: Vec<time::OffsetDateTime> = (0..slots)
        .rev()
        .map(|i| last - time::Duration::hours(i64::try_from(i).unwrap_or(0)))
        .collect();
    let max = buckets
        .values()
        .map(|m| m.values().sum::<i64>())
        .max()
        .unwrap_or(1)
        .max(1);
    let (w, h) = (1000.0_f64, 200.0_f64);
    #[allow(clippy::cast_precision_loss)]
    let bw = w / slots as f64;
    let gap = (bw * 0.18).min(4.0);
    let label: fn(&str) -> String = label.unwrap_or(|s: &str| s.replace('_', " "));
    let mut rects = Vec::new();
    #[allow(clippy::cast_precision_loss)]
    for (i, t) in times.iter().enumerate() {
        let Some(m) = buckets.get(t) else { continue };
        let mut y = h;
        for k in &keys {
            let v = m.get(k).copied().unwrap_or(0);
            if v == 0 {
                continue;
            }
            let hh = (v as f64 / max as f64) * (h - 4.0);
            y -= hh;
            rects.push(view! {
                <rect x=format!("{:.2}", i as f64 * bw + gap / 2.0) y=format!("{y:.2}") width=format!("{:.2}", (bw - gap).max(0.5)) height=format!("{hh:.2}") fill=color_for(k, &keys)>
                    <title>{format!("{} · {}: {v}", fmt_time(*t), label(k))}</title>
                </rect>
            });
        }
    }
    let first = times.first().copied().map(fmt_time).unwrap_or_default();
    let legend = keys.clone();
    view! {
        <div class="chart">
            <div class="chart-plot">
                <div class="y-axis"><span>{thousands(max)}</span><span>{thousands(max / 2)}</span><span>"0"</span></div>
                <svg viewBox=format!("0 0 {w} {h}") preserveAspectRatio="none" role="img">
                    <line class="grid-line" x1="0" y1="1" x2=w y2="1" vector-effect="non-scaling-stroke"/>
                    <line class="grid-line" x1="0" y1=h / 2.0 x2=w y2=h / 2.0 vector-effect="non-scaling-stroke"/>
                    <line class="axis" x1="0" y1=h x2=w y2=h vector-effect="non-scaling-stroke"/>
                    {rects}
                </svg>
            </div>
            <div class="x-axis"><span>{first}</span><span>{fmt_time(last)}</span></div>
            <div class="legend">
                {legend.into_iter().map(|k| { let c = color_for(&k, &keys); let l = label(&k); view! { <span><i style=format!("background:{c}")></i>{l}</span> } }).collect_view()}
            </div>
        </div>
    }
    .into_any()
}

/// Horizontal bars for labelled counts.
#[component]
pub fn HBars(counts: Vec<Count>) -> impl IntoView {
    if counts.is_empty() {
        return view! { <Empty title="Nothing to show"/> }.into_any();
    }
    let max = counts.iter().map(|c| c.value).max().unwrap_or(1).max(1);
    view! {
        <div class="bars">
            {counts.into_iter().map(|c| {
                #[allow(clippy::cast_precision_loss)]
                let pct = c.value as f64 / max as f64 * 100.0;
                view! {
                    <div class="bar-row">
                        <span class="mono small" title=c.key.clone()>{c.key.clone()}</span>
                        <div class="track"><div class="bar" style=format!("width:{pct:.1}%")></div></div>
                        <span class="small right">{thousands(c.value)}</span>
                    </div>
                }
            }).collect_view()}
        </div>
    }
    .into_any()
}

// ---- shell ----------------------------------------------------------------------------------

fn set_theme(dark: bool) {
    #[cfg(feature = "hydrate")]
    {
        if let Some(doc) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.document_element())
        {
            let _ = doc.set_attribute("data-theme", if dark { "dark" } else { "light" });
        }
        if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = s.set_item("ferroacs-theme", if dark { "dark" } else { "light" });
        }
    }
    let _ = dark;
}

fn initial_dark() -> bool {
    #[cfg(feature = "hydrate")]
    {
        let w = web_sys::window();
        if let Some(t) = w
            .as_ref()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("ferroacs-theme").ok().flatten())
        {
            return t == "dark";
        }
        return w
            .and_then(|w| w.match_media("(prefers-color-scheme: dark)").ok().flatten())
            .is_some_and(|m| m.matches());
    }
    #[allow(unreachable_code)]
    false
}

#[component]
pub fn Shell(user: User, children: Children) -> impl IntoView {
    let collapsed = RwSignal::new(false);
    let drawer = RwSignal::new(false);
    let dark = RwSignal::new(false);
    Effect::new(move |_| dark.set(initial_dark()));
    let query = RwSignal::new(String::new());
    let navigate = use_navigate();
    let toggle_theme = move |_| {
        let d = !dark.get_untracked();
        dark.set(d);
        set_theme(d);
    };
    let on_search = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let q = query.get_untracked();
        navigate(&format!("/devices?q={}", js_escape(&q)), Default::default());
    };
    let admin = user.role == ferroacs_model::api::Role::Admin;
    let initials: String = user
        .username
        .as_str()
        .chars()
        .take(2)
        .collect::<String>()
        .to_uppercase();
    let close = move |_| drawer.set(false);
    view! {
        <div class="app" class:collapsed=move || collapsed.get() class:drawer-open=move || drawer.get()>
            <aside class="sidebar" aria-label="Navigation">
                <div class="brand"><div class="logo"><Icon name="zap"/></div><span>"ferroacs"</span></div>
                <nav class="nav" on:click=close>
                    <div class="section">"Overview"</div>
                    <A href="/" attr:title="Dashboard"><Icon name="home"/><span>"Dashboard"</span></A>
                    <A href="/reports" attr:title="Reports"><Icon name="reports"/><span>"Reports"</span></A>
                    <div class="section">"Fleet"</div>
                    <A href="/devices" attr:title="Devices"><Icon name="devices"/><span>"Devices"</span></A>
                    <A href="/unit-types" attr:title="Unit types"><Icon name="types"/><span>"Unit types"</span></A>
                    <A href="/jobs" attr:title="Jobs"><Icon name="jobs"/><span>"Jobs"</span></A>
                    <A href="/syslog" attr:title="Syslog"><Icon name="logs"/><span>"Syslog"</span></A>
                    <div class="section">"System"</div>
                    <Show when=move || admin><A href="/users" attr:title="Users"><Icon name="users"/><span>"Users"</span></A></Show>
                    <A href="/cluster" attr:title="Cluster"><Icon name="cluster"/><span>"Cluster"</span></A>
                </nav>
            </aside>
            <div class="overlay" on:click=close></div>
            <div class="main">
                <header class="topbar">
                    <button class="icon-btn only-mobile" aria-label="Open menu" on:click=move |_| drawer.update(|d| *d = !*d)><Icon name="menu"/></button>
                    <button class="icon-btn only-desktop collapse-btn" aria-label="Collapse sidebar" title="Collapse sidebar" on:click=move |_| collapsed.update(|c| *c = !*c)><Icon name="collapse"/></button>
                    <form class="search" role="search" on:submit=on_search>
                        <Icon name="search"/>
                        <input type="search" placeholder="Search devices by id, serial or IP…" aria-label="Search devices"
                            prop:value=move || query.get() on:input=move |e| query.set(event_target_value(&e))/>
                    </form>
                    <div class="spacer"></div>
                    <button class="icon-btn" aria-label="Toggle theme" on:click=toggle_theme>
                        <Show when=move || dark.get() fallback=|| view! { <Icon name="moon"/> }><Icon name="sun"/></Show>
                    </button>
                    <div class="avatar" title=user.username.to_string()>{initials}</div>
                    <button class="icon-btn" aria-label="Sign out" on:click=move |_| {
                        leptos::task::spawn_local(async move {
                            // The identity provider ends its own session and comes back to /login.
                            let idp = crate::server::logout().await.ok().flatten();
                            let to = idp.unwrap_or_else(|| "/login".to_owned());
                            #[cfg(feature = "hydrate")]
                            if let Some(w) = web_sys::window() { let _ = w.location().set_href(&to); }
                            #[cfg(not(feature = "hydrate"))]
                            let _ = to;
                        });
                    }><Icon name="logout"/></button>
                </header>
                <main class="content">{children()}</main>
            </div>
        </div>
    }
}

/// Minimal query-string escaping for search terms.
pub fn js_escape(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(char::from(b));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut o, format_args!("%{b:02X}"));
        }
    }
    o
}

/// A link styled as a button.
#[component]
pub fn LinkButton(
    href: String,
    children: Children,
    #[prop(optional)] primary: bool,
) -> impl IntoView {
    view! { <A href=href attr:class=if primary { "btn primary" } else { "btn" }>{children()}</A> }
}

/// One editable row; signals per field so typing never re-renders the list (keeps focus).
#[derive(Clone, Copy)]
pub struct EditRow {
    pub id: u32,
    pub path: RwSignal<String>,
    pub op: RwSignal<String>,
    pub value: RwSignal<String>,
}

impl EditRow {
    pub fn new(id: u32, op: &str) -> Self {
        Self {
            id,
            path: RwSignal::new(String::new()),
            op: RwSignal::new(op.to_owned()),
            value: RwSignal::new(String::new()),
        }
    }
}

fn add_row(rows: RwSignal<Vec<EditRow>>, next: StoredValue<u32>, op: &str) {
    let id = next.get_value();
    next.set_value(id + 1);
    rows.update(|r| r.push(EditRow::new(id, op)));
}

/// Desired values (`path = value`) checked against the unit type schema: the path must exist
/// and be writable, and the value must parse as the parameter's type.
pub fn build_values(
    rows: &[EditRow],
    schema: &ferroacs_model::schema::Schema,
) -> Result<ferroacs_model::api::Values, String> {
    use ferroacs_model::param::{ParameterPath, TypedValue};
    let mut out = ferroacs_model::api::Values::new();
    for r in rows {
        let p = r.path.get_untracked();
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let path = ParameterPath::try_from(p).map_err(|e| format!("{p}: {e}"))?;
        let def = schema
            .get(&path)
            .ok_or_else(|| format!("{p} is not in this unit type's parameters"))?;
        if !def.flags.is_writable() {
            return Err(format!("{p} is read-only"));
        }
        let v =
            TypedValue::new(def.ty, r.value.get_untracked()).map_err(|e| format!("{p}: {e}"))?;
        out.insert(path, v);
    }
    if out.is_empty() {
        return Err("Add at least one value".into());
    }
    Ok(out)
}

/// Editor for desired values with path suggestions from the unit type schema.
#[component]
pub fn ValuesEditor(
    rows: RwSignal<Vec<EditRow>>,
    schema: ferroacs_model::schema::Schema,
) -> impl IntoView {
    let next = StoredValue::new(1000u32);
    if rows.get_untracked().is_empty() {
        add_row(rows, next, "");
    }
    let list_id = "values-editor-paths";
    let options = schema
        .iter()
        .filter(|d| d.flags.is_writable())
        .map(|d| view! { <option value=d.path.to_string()>{format!("{:?}", d.ty)}</option> })
        .collect_view();
    view! {
        <div class="edit-rows">
            <datalist id=list_id>{options}</datalist>
            <For each=move || rows.get() key=|r| r.id let:r>
                <div class="edit-row">
                    <input class="input mono" list=list_id placeholder="Device.WiFi.SSID.1.SSID" prop:value=move || r.path.get() on:input=move |e| r.path.set(event_target_value(&e))/>
                    <span class="op">"="</span>
                    <input class="input" placeholder="value" prop:value=move || r.value.get() on:input=move |e| r.value.set(event_target_value(&e))/>
                    <button class="btn ghost icon" type="button" aria-label="Remove" on:click=move |_| rows.update(|v| v.retain(|x| x.id != r.id))><Icon name="x"/></button>
                </div>
            </For>
            <button class="btn ghost small" type="button" on:click=move |_| add_row(rows, next, "")><Icon name="plus"/>"Add value"</button>
        </div>
    }
}

const COND_OPS: [(&str, &str); 10] = [
    ("eq", "="),
    ("ne", "≠"),
    ("like", "like"),
    ("not_like", "not like"),
    ("lt", "<"),
    ("le", "≤"),
    ("gt", ">"),
    ("ge", "≥"),
    ("exists", "exists"),
    ("missing", "missing"),
];

/// Group filter conditions (all must hold). `=`/`≠` compare numerically when the schema says
/// the parameter is numeric; `<` … `≥` need a number; `like` uses `%` and `_` wildcards.
pub fn build_filter(
    rows: &[EditRow],
    schema: &ferroacs_model::schema::Schema,
) -> Result<ferroacs_model::group::GroupFilter, String> {
    use ferroacs_model::group::{Condition, GroupFilter, NumOp, TextOp};
    use ferroacs_model::param::{ParamType, ParameterPath};
    let mut out = Vec::new();
    for r in rows {
        let p = r.path.get_untracked();
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let path = ParameterPath::try_from(p).map_err(|e| format!("{p}: {e}"))?;
        let numeric = schema.get(&path).is_some_and(|d| {
            matches!(
                d.ty,
                ParamType::Int | ParamType::UnsignedInt | ParamType::Long | ParamType::UnsignedLong
            )
        });
        let value = r.value.get_untracked();
        let num = || {
            value
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("{p}: \"{value}\" is not a whole number"))
        };
        let op = r.op.get_untracked();
        out.push(match op.as_str() {
            "exists" => Condition::Exists { path },
            "missing" => Condition::Missing { path },
            "lt" | "le" | "gt" | "ge" => Condition::Number {
                path,
                op: match op.as_str() {
                    "lt" => NumOp::Lt,
                    "le" => NumOp::Le,
                    "gt" => NumOp::Gt,
                    _ => NumOp::Ge,
                },
                value: num()?,
            },
            "eq" | "ne" if numeric => Condition::Number {
                path,
                op: if op == "eq" { NumOp::Eq } else { NumOp::Ne },
                value: num()?,
            },
            _ => Condition::Text {
                path,
                op: match op.as_str() {
                    "ne" => TextOp::Ne,
                    "like" => TextOp::Like,
                    "not_like" => TextOp::NotLike,
                    _ => TextOp::Eq,
                },
                value,
            },
        });
    }
    Ok(GroupFilter(out))
}

/// Condition builder for group filters; no conditions = every device of the unit type.
#[component]
pub fn ConditionBuilder(
    rows: RwSignal<Vec<EditRow>>,
    schema: ferroacs_model::schema::Schema,
) -> impl IntoView {
    let next = StoredValue::new(1u32);
    let list_id = "condition-builder-paths";
    let options = schema
        .iter()
        .map(|d| view! { <option value=d.path.to_string()/> })
        .collect_view();
    view! {
        <div class="edit-rows">
            <datalist id=list_id>{options}</datalist>
            <Show when=move || rows.get().is_empty()>
                <span class="help">"No conditions: the group contains every device of this unit type."</span>
            </Show>
            <For each=move || rows.get() key=|r| r.id let:r>
                <div class="edit-row">
                    <input class="input mono" list=list_id placeholder="Device.DeviceInfo.ModelName" prop:value=move || r.path.get() on:input=move |e| r.path.set(event_target_value(&e))/>
                    <select class="input op" on:change=move |e| r.op.set(event_target_value(&e))>
                        {COND_OPS.iter().map(|(v, l)| view! { <option value=*v selected=move || r.op.get() == *v>{*l}</option> }).collect_view()}
                    </select>
                    <Show when=move || !matches!(r.op.get().as_str(), "exists" | "missing") fallback=|| view! { <span></span> }>
                        <input class="input" placeholder="value (% and _ for like)" prop:value=move || r.value.get() on:input=move |e| r.value.set(event_target_value(&e))/>
                    </Show>
                    <button class="btn ghost icon" type="button" aria-label="Remove" on:click=move |_| rows.update(|v| v.retain(|x| x.id != r.id))><Icon name="x"/></button>
                </div>
            </For>
            <button class="btn ghost small" type="button" on:click=move |_| add_row(rows, next, "eq")><Icon name="plus"/>"Add condition"</button>
        </div>
    }
}
