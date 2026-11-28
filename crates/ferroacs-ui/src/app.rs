use leptos::prelude::*;
use leptos_meta::{MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::components::{ParentRoute, Route, Router, Routes};
use leptos_router::path;

use crate::components::{Loading, Shell, Toasts};
use crate::pages::fleet::{
    ClusterPage, JobPage, JobsPage, NewJobPage, ProfilePage, SyslogPage, UnitTypePage,
    UnitTypesPage, UsersPage,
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
                <Route path=path!("/login") view=Login/>
                <ParentRoute path=path!("") view=Protected>
                    <Route path=path!("/") view=DashboardPage/>
                    <Route path=path!("/reports") view=ReportsPage/>
                    <Route path=path!("/devices") view=DevicesPage/>
                    <Route path=path!("/devices/:id") view=DevicePage/>
                    <Route path=path!("/unit-types") view=UnitTypesPage/>
                    <Route path=path!("/unit-types/:id") view=UnitTypePage/>
                    <Route path=path!("/profiles/:id") view=ProfilePage/>
                    <Route path=path!("/jobs") view=JobsPage/>
                    <Route path=path!("/jobs/new") view=NewJobPage/>
                    <Route path=path!("/jobs/:id") view=JobPage/>
                    <Route path=path!("/syslog") view=SyslogPage/>
                    <Route path=path!("/users") view=UsersPage/>
                    <Route path=path!("/cluster") view=ClusterPage/>
                </ParentRoute>
            </Routes>
        </Router>
    }
}

/// Layout for signed-in pages; redirects to the login page otherwise.
#[component]
fn Protected() -> impl IntoView {
    let me = Resource::new(|| (), |()| crate::server::whoami());
    view! {
        <Transition fallback=|| view! { <Loading rows=6/> }>
            {move || match me.get() {
                Some(Ok(Some(user))) => view! { <Shell user=user><leptos_router::components::Outlet/></Shell> }.into_any(),
                Some(_) => view! { <leptos_router::components::Redirect path="/login"/> }.into_any(),
                None => view! { <Loading rows=6/> }.into_any(),
            }}
        </Transition>
    }
}
