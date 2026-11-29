use leptos::prelude::*;
use leptos_meta::{MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::components::{ParentRoute, Route, Router, Routes};
use leptos_router::{SsrMode, path};

use crate::components::{Loading, Shell, Toasts, js_escape};
use crate::pages::fleet::{
    ClusterPage, JobPage, JobsPage, NewJobPage, ProfilePage, SyslogPage, UnitTypePage,
    UnitTypesPage, UserPage, UsersPage,
};
use crate::pages::overview::{
    DashboardPage, DevicePage, DevicesPage, Login, NotFound, ReportsPage,
};

/// HTML shell rendered by the server. The inline script applies the saved theme before paint.
pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width, initial-scale=1"/>
                <meta name="color-scheme" content="light dark"/>
                <script>"try{var t=localStorage.getItem('ferroacs-theme');if(t)document.documentElement.dataset.theme=t}catch(e){}"</script>
                <AutoReload options=options.clone()/>
                <HydrationScripts options/>
                <MetaTags/>
            </head>
            <body>
                <App/>
            </body>
        </html>
    }
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    view! {
        <Stylesheet id="leptos" href="/pkg/ferroacs.css"/>
        <Title formatter=|t| format!("{t} · ferroacs")/>
        <Toasts/>
        <Router>
            <Routes fallback=NotFound>
                // Sent whole: the links to the identity providers work before any script runs.
                <Route path=path!("/login") ssr=SsrMode::Async view=|| view! { <Title text="Sign in"/><Login/> }/>
                <ParentRoute path=path!("") view=Protected>
                    <Route path=path!("/") view=|| view! { <Title text="Dashboard"/><DashboardPage/> }/>
                    <Route path=path!("/reports") view=|| view! { <Title text="Reports"/><ReportsPage/> }/>
                    <Route path=path!("/devices") view=|| view! { <Title text="Devices"/><DevicesPage/> }/>
                    <Route path=path!("/devices/:id") view=|| view! { <ParamTitle prefix="Device"/><DevicePage/> }/>
                    <Route path=path!("/unit-types") view=|| view! { <Title text="Unit types"/><UnitTypesPage/> }/>
                    <Route path=path!("/unit-types/:id") view=|| view! { <ParamTitle prefix="Unit type"/><UnitTypePage/> }/>
                    <Route path=path!("/profiles/:id") view=|| view! { <ParamTitle prefix="Profile"/><ProfilePage/> }/>
                    <Route path=path!("/jobs") view=|| view! { <Title text="Jobs"/><JobsPage/> }/>
                    <Route path=path!("/jobs/new") view=|| view! { <Title text="New job"/><NewJobPage/> }/>
                    <Route path=path!("/jobs/:id") view=|| view! { <ParamTitle prefix="Job"/><JobPage/> }/>
                    <Route path=path!("/syslog") view=|| view! { <Title text="Syslog"/><SyslogPage/> }/>
                    <Route path=path!("/users") view=|| view! { <Title text="Users"/><UsersPage/> }/>
                    <Route path=path!("/users/:id") view=|| view! { <ParamTitle prefix="User"/><UserPage/> }/>
                    <Route path=path!("/cluster") view=|| view! { <Title text="Cluster"/><ClusterPage/> }/>
                </ParentRoute>
            </Routes>
        </Router>
    }
}

/// Layout for signed-in pages; redirects to the login page otherwise.
#[component]
fn Protected() -> impl IntoView {
    let me = Resource::new(|| (), |()| crate::server::whoami());
    // Signing in through an identity provider comes back to the page that asked for it.
    let location = leptos_router::hooks::use_location();
    let login = move || {
        let path = location.pathname.get_untracked();
        let query = location.search.get_untracked();
        match (path.as_str(), query.as_str()) {
            ("/", "") => "/login".to_owned(),
            (_, "") => format!("/login?return_to={}", js_escape(&path)),
            (_, query) => {
                let query = query.trim_start_matches('?');
                format!("/login?return_to={}", js_escape(&format!("{path}?{query}")))
            }
        }
    };
    view! {
        <Transition fallback=|| view! { <Loading rows=6/> }>
            {move || match me.get() {
                Some(Ok(Some(user))) => view! { <Shell user=user><leptos_router::components::Outlet/></Shell> }.into_any(),
                Some(_) => view! { <leptos_router::components::Redirect path=login()/> }.into_any(),
                None => view! { <Loading rows=6/> }.into_any(),
            }}
        </Transition>
    }
}

/// Page title from the route's `:id` (device id, job number, …).
#[component]
fn ParamTitle(prefix: &'static str) -> impl IntoView {
    let params = leptos_router::hooks::use_params_map();
    view! { <Title text=move || format!("{prefix} {}", params.get().get("id").unwrap_or_default())/> }
}
