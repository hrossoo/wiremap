//! The Wiremap desktop application.
//!
//! The window is a thin shell: the engine runs in this same process and serves both the
//! API and the interface on the loopback address, and the window simply shows it. That
//! keeps one code path for the packaged app and for running the engine on its own, and
//! it means a capture never leaves this machine even in principle.

// Stop a second console window appearing alongside the app on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog_stub())
        .setup(|app| {
            // The engine chooses its own free port, so the window cannot be declared in
            // the configuration file: it is built once the address is known.
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let running = runtime.block_on(async { wiremap_engine::api::serve(None).await })?;
            let (info, _handle) = running;

            let url = format!(
                "http://{}:{}/?token={}",
                info.addr.ip(),
                info.addr.port(),
                info.token
            );

            // Printed so the engine can be reached from a terminal while developing,
            // and so a start-up problem is visible rather than silent.
            println!("Wiremap engine listening on {}", info.addr);
            eprintln!("Wiremap window opening at {url}");

            // The runtime must outlive this function or the server stops with it.
            std::mem::forget(runtime);

            let window = WebviewWindowBuilder::new(
                app,
                "main",
                WebviewUrl::External(url.parse().expect("the engine's address is a valid URL")),
            )
            .title("Wiremap")
            .inner_size(1440.0, 900.0)
            .min_inner_size(900.0, 600.0)
            .resizable(true)
            // The interface is dark; matching the window chrome avoids a white flash
            // while the first paint happens.
            .background_color(tauri::window::Color(10, 12, 17, 255))
            .build()?;

            // A file dropped on the window arrives as a real path, which the engine can
            // read directly without the bytes going through an upload.
            let handle = app.handle().clone();
            window.on_window_event(move |event| {
                if let tauri::WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) =
                    event
                {
                    let paths: Vec<String> =
                        paths.iter().map(|p| p.display().to_string()).collect();
                    send_paths_to_window(&handle, &paths);
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Wiremap could not start")
        .run(|handle, event| {
            // Opening a capture from Finder, or dropping one on the dock icon, arrives
            // here rather than as a window drop. Without this the app would open and
            // ignore the file it was asked to show, which is worse than not claiming
            // the file type at all.
            if let tauri::RunEvent::Opened { urls } = event {
                let paths: Vec<String> = urls
                    .iter()
                    .filter_map(|u| u.to_file_path().ok())
                    .map(|p| p.display().to_string())
                    .collect();
                if paths.is_empty() {
                    return;
                }
                send_paths_to_window(handle, &paths);
            }
        });
}

/// Hands file paths to the interface, which decides which session they join.
fn send_paths_to_window(handle: &tauri::AppHandle, paths: &[String]) {
    let Some(window) = handle.get_webview_window("main") else {
        return;
    };
    let payload = serde_json::json!({ "paths": paths });
    let _ = window.eval(&format!(
        "window.dispatchEvent(new CustomEvent('wiremap-files-dropped', \
         {{ detail: {payload} }}))"
    ));
}

/// Tauri requires at least one plugin registration call in this position for the builder
/// chain to type-check in some versions; this is a no-op placeholder that keeps the
/// shape stable if real plugins are added later.
fn tauri_plugin_dialog_stub() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("wiremap").build()
}
