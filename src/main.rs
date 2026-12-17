#![windows_subsystem = "windows"]

use eframe::egui::{self, Color32, Frame, Margin, RichText, Rounding, Stroke, Vec2};
use regex::Regex;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct ProtonConfig {
    proxies: Option<Vec<ProtonProxy>>,
}

#[derive(Debug, Deserialize)]
struct ProtonProxy {
    name: Option<String>,
    server: Option<String>,
    port: Option<serde_yaml::Value>,
    #[serde(rename = "private-key")]
    private_key: Option<String>,
    #[serde(rename = "public-key")]
    public_key: Option<String>,
}

enum DialogAction {
    Replace,
    Add,
    Cancel,
}

struct MergerApp {
    src_path: String,
    tgt_path: String,
    status_msg: Option<(String, bool)>,
    pending_replace_dialog: Option<PendingMerge>,
}

struct PendingMerge {
    tgt_text: String,
    proton_proxies_text: String,
}

impl Default for MergerApp {
    fn default() -> Self {
        Self {
            src_path: String::new(),
            tgt_path: String::new(),
            status_msg: None,
            pending_replace_dialog: None,
        }
    }
}

impl MergerApp {
    fn apply_dark_style(&self, ctx: &egui::Context) {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::from_rgb(18, 20, 24);
        visuals.window_fill = Color32::from_rgb(24, 27, 33);
        visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(26, 29, 36);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(215, 220, 228));
        visuals.widgets.inactive.bg_fill = Color32::from_rgb(34, 38, 47);
        visuals.widgets.inactive.rounding = Rounding::same(6.0);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(46, 52, 64);
        visuals.widgets.hovered.rounding = Rounding::same(6.0);
        visuals.widgets.active.bg_fill = Color32::from_rgb(59, 130, 246);
        visuals.widgets.active.rounding = Rounding::same(6.0);
        visuals.selection.bg_fill = Color32::from_rgb(37, 99, 235);
        ctx.set_visuals(visuals);
    }

    fn pick_yaml_file(&self) -> Option<PathBuf> {
        rfd::FileDialog::new()
            .add_filter("YAML Files", &["yaml", "yml"])
            .add_filter("All Files", &["*"])
            .pick_file()
    }

    fn build_proton_proxies_block(proxies: &[ProtonProxy]) -> String {
        let mut lines = vec!["# ===== Proton ПРОКСИ =====".to_string()];
        for p in proxies {
            let raw_name = p.name.as_deref().unwrap_or("").trim();
            let p_name = if raw_name.starts_with("[🛡️]") {
                raw_name.to_string()
            } else {
                let clean = raw_name.replace("🇳🇱 ", "");
                format!("[🛡️] 🇳🇱 {clean}")
            };

            let port_str = match &p.port {
                Some(serde_yaml::Value::Number(n)) => n.to_string(),
                Some(serde_yaml::Value::String(s)) => s.clone(),
                Some(other) => format!("{other:?}"),
                None => String::new(),
            };

            lines.push(format!("- name: \"{p_name}\""));
            lines.push("  <<: *warp-proton".to_string());
            lines.push(format!("  server: {}", p.server.as_deref().unwrap_or("")));
            lines.push(format!("  port: {port_str}"));
            lines.push(format!("  private-key: {}", p.private_key.as_deref().unwrap_or("")));
            lines.push(format!("  public-key: {}", p.public_key.as_deref().unwrap_or("")));
            lines.push(String::new());
        }
        format!("{}\n", lines.join("\n"))
    }

    fn warp_proton_block() -> &'static str {
        "# ===== ОБЩАЯ ЧАСТЬ ДЛЯ Proton =====  \n\
         warp-proton: &warp-proton\n\
         type: wireguard  \n\
         ip: 10.2.0.2/32\n\
         ipv6: 2a07:b944::2:2/128\n\
         allowed-ips: ['0.0.0.0/0', '::/0']\n\
         udp: true\n\
         mtu: 1420\n\
         remote-dns-resolve: true\n\
         persistent-keepalive: 25\n\
         dns: [10.2.0.1, 2a07:b944::2:1]\n\
         amnezia-wg-option:\n\
         i1: <b 0xc400000001015c000040570b2e25e1a2fb2e1d5cf2bfdaeb0ca79c3255f6384628e6e6c22adb43440db63fa1d26ad16120d9cbdbf0dc2f7a8eb3525561b193c6b6a0ef44e8d118c3b04a3ae880c081a9b9e97321315915787938abd8b925506b830d>\n\n"
    }

    fn finalize_merge(&mut self, mut tgt_text: String, proton_proxies_text: &str, replace_existing: bool) {
        if replace_existing {
            if let Ok(re_warp) = Regex::new(r"(?s)# ===== ОБЩАЯ ЧАСТЬ ДЛЯ Proton =====.*?warp-proton:.*?(?:\n\S|\n# ===|\nproxies:)") {
                tgt_text = re_warp.replace(&tgt_text, |caps: &regex::Captures| {
                    let m = caps.get(0).map(|x| x.as_str()).unwrap_or("");
                    if m.contains("\nproxies:") {
                        "\nproxies:".to_string()
                    } else if let Some(idx) = m.rfind("\n# ===") {
                        m[idx..].to_string()
                    } else if let Some(idx) = m.rfind('\n') {
                        m[idx..].to_string()
                    } else {
                        String::new()
                    }
                }).into_owned();
            }

            if let Ok(re_proxies) = Regex::new(r"(?s)# ===== Proton ПРОКСИ =====.*?(?:\n# ===|\nrule-providers:|\nproxy-groups:|\n[a-zA-Z0-9_-]+:)") {
                tgt_text = re_proxies.replace(&tgt_text, |caps: &regex::Captures| {
                    let m = caps.get(0).map(|x| x.as_str()).unwrap_or("");
                    if let Some(idx) = m.rfind('\n') {
                        m[idx..].to_string()
                    } else {
                        String::new()
                    }
                }).into_owned();
            }
        }

        if !tgt_text.contains("warp-proton:") {
            if let Ok(re_root_proxies) = Regex::new(r"(?m)^proxies:") {
                if re_root_proxies.is_match(&tgt_text) {
                    tgt_text = re_root_proxies
                        .replace(&tgt_text, format!("{}proxies:", Self::warp_proton_block()))
                        .into_owned();
                }
            }
        }

        let next_section = Regex::new(r"(?m)^(# === BEGIN RULE-PROVIDERS|# === BEGIN PROXY-GROUPS|rule-providers:|proxy-groups:)")
            .ok()
            .and_then(|re| re.find(&tgt_text));

        if let Some(m) = next_section {
            let pos = m.start();
            let (before, after) = tgt_text.split_at(pos);
            tgt_text = format!("{before}{proton_proxies_text}\n{after}");
        } else {
            tgt_text.push_str(&format!("\n{proton_proxies_text}"));
        }

        let save_path = rfd::FileDialog::new()
            .add_filter("YAML Files", &["yaml", "yml"])
            .set_file_name("config_fixed_perfect.yaml")
            .save_file();

        if let Some(path) = save_path {
            match fs::write(&path, tgt_text) {
                Ok(_) => {
                    self.status_msg = Some(("Конфиг успешно обновлён.".to_string(), true));
                }
                Err(e) => {
                    self.status_msg = Some((format!("Ошибка сохранения: {e}"), false));
                }
            }
        } else {
            self.status_msg = Some(("Сохранение отменено.".to_string(), false));
        }
    }

    fn start_process(&mut self) {
        let src = self.src_path.trim();
        let tgt = self.tgt_path.trim();

        if src.is_empty() || tgt.is_empty() {
            self.status_msg = Some(("Укажите оба файла.".to_string(), false));
            return;
        }

        let src_content = match fs::read_to_string(src) {
            Ok(c) => c,
            Err(e) => {
                self.status_msg = Some((format!("Ошибка чтения Proton-файла: {e}"), false));
                return;
            }
        };

        let parsed: ProtonConfig = match serde_yaml::from_str(&src_content) {
            Ok(p) => p,
            Err(e) => {
                self.status_msg = Some((format!("Ошибка парсинга YAML: {e}"), false));
                return;
            }
        };

        let proxies = match parsed.proxies {
            Some(ref list) if !list.is_empty() => list,
            _ => {
                self.status_msg = Some(("В файле Proton не найдено прокси.".to_string(), false));
                return;
            }
        };

        let tgt_text = match fs::read_to_string(tgt) {
            Ok(t) => t,
            Err(e) => {
                self.status_msg = Some((format!("Ошибка чтения целевого конфига: {e}"), false));
                return;
            }
        };

        let proton_proxies_text = Self::build_proton_proxies_block(proxies);
        let has_proton = tgt_text.contains("# ===== Proton ПРОКСИ =====") || tgt_text.contains("warp-proton:");

        if has_proton {
            self.pending_replace_dialog = Some(PendingMerge {
                tgt_text,
                proton_proxies_text,
            });
        } else {
            self.finalize_merge(tgt_text, &proton_proxies_text, true);
        }
    }
}

impl eframe::App for MergerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.apply_dark_style(ctx);

        let placement_logic_tooltip = "\
1. 'warp-proton' помещается ПЕРЕД корневой секцией 'proxies:'.\n\
2. Proton прокси помещаются в САМЫЙ КОНЕЦ списка 'proxies:'\n\
   (перед 'rule-providers:' или 'proxy-groups:').\n\
3. Если Proton уже есть, предлагает выбор: ЗАМЕНИТЬ или ДОБАВИТЬ.\n\
4. Корневые ключи не путаются с параметрами внутри прокси-групп.";

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(4.0);

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Clash Proton Merger")
                        .size(16.0)
                        .strong()
                        .color(Color32::from_rgb(235, 240, 248)),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let info_badge = ui.add(
                        egui::Button::new(
                            RichText::new("(i)")
                                .size(13.0)
                                .strong()
                                .color(Color32::from_rgb(130, 177, 255)),
                        )
                        .frame(true)
                        .min_size(Vec2::new(26.0, 24.0)),
                    );

                    info_badge.on_hover_ui(|ui| {
                        ui.set_max_width(360.0);
                        ui.label(
                            RichText::new("Логика размещения")
                                .strong()
                                .color(Color32::from_rgb(147, 197, 253)),
                        );
                        ui.add_space(4.0);
                        ui.label(RichText::new(placement_logic_tooltip).size(12.0));
                    });
                });
            });

            ui.add_space(10.0);

            Frame::none()
                .fill(Color32::from_rgb(26, 29, 36))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(45, 51, 63)))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::same(10.0))
                .show(ui, |ui| {
                    egui::Grid::new("files_grid")
                        .num_columns(3)
                        .spacing([8.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Proton YAML").size(12.5).color(Color32::from_rgb(185, 193, 206)));
                            ui.add_sized(
                                [230.0, 24.0],
                                egui::TextEdit::singleline(&mut self.src_path).hint_text("Путь к исходному YAML..."),
                            );
                            if ui.button("Обзор").clicked() {
                                if let Some(path) = self.pick_yaml_file() {
                                    self.src_path = path.display().to_string();
                                    self.status_msg = None;
                                }
                            }
                            ui.end_row();

                            ui.label(RichText::new("Clash конфиг").size(12.5).color(Color32::from_rgb(185, 193, 206)));
                            ui.add_sized(
                                [230.0, 24.0],
                                egui::TextEdit::singleline(&mut self.tgt_path).hint_text("Путь к целевому конфигу..."),
                            );
                            if ui.button("Обзор").clicked() {
                                if let Some(path) = self.pick_yaml_file() {
                                    self.tgt_path = path.display().to_string();
                                    self.status_msg = None;
                                }
                            }
                            ui.end_row();
                        });
                });

            ui.add_space(12.0);

            let run_btn = ui.add_sized(
                [ui.available_width(), 34.0],
                egui::Button::new(
                    RichText::new("Обновить конфиг")
                        .strong()
                        .size(13.5)
                        .color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(37, 99, 235)),
            );

            if run_btn.clicked() {
                self.start_process();
            }

            if let Some((ref msg, is_ok)) = self.status_msg {
                ui.add_space(8.0);
                let color = if is_ok {
                    Color32::from_rgb(74, 222, 128)
                } else {
                    Color32::from_rgb(248, 113, 113)
                };
                ui.label(RichText::new(msg).size(12.0).color(color));
            }
        });

        if let Some(pending) = self.pending_replace_dialog.take() {
            let mut keep_open = true;
            let mut action: Option<DialogAction> = None;

            egui::Window::new("Секция Proton найдена")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .open(&mut keep_open)
                .show(ctx, |ui| {
                    ui.set_max_width(310.0);
                    ui.label("В целевом конфиге уже есть настройки Proton. Заменить старые или добавить к ним?");
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Заменить").clicked() {
                            action = Some(DialogAction::Replace);
                        }
                        if ui.button("Добавить").clicked() {
                            action = Some(DialogAction::Add);
                        }
                        if ui.button("Отмена").clicked() {
                            action = Some(DialogAction::Cancel);
                        }
                    });
                });

            match action {
                Some(DialogAction::Replace) => {
                    self.finalize_merge(pending.tgt_text, &pending.proton_proxies_text, true);
                }
                Some(DialogAction::Add) => {
                    self.finalize_merge(pending.tgt_text, &pending.proton_proxies_text, false);
                }
                Some(DialogAction::Cancel) => {}
                None if keep_open => {
                    self.pending_replace_dialog = Some(pending);
                }
                None => {}
            }
        }
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([400.0, 210.0])
            .with_min_inner_size([360.0, 195.0])
            .with_resizable(true),
        ..Default::default()
    };

    eframe::run_native(
        "Clash Proton Merger",
        options,
        Box::new(|_cc| Ok(Box::new(MergerApp::default()))),
    )
}
