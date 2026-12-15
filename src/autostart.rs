//! Windows oturumu açılınca başlatma. Uygulama yönetici istediği için Run anahtarı değil,
//! en yüksek yetkiyle çalışan bir zamanlanmış görev kullanılır (her açılışta UAC sorulmaz).

use crate::sysdns::CREATE_NO_WINDOW;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

const TASK: &str = "SuperDpi";

fn schtasks(args: &[&str]) -> Result<(), String> {
    let o = Command::new("schtasks")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("schtasks: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("schtasks: {}", String::from_utf8_lossy(&o.stderr).trim()))
    }
}

pub fn is_enabled() -> bool {
    schtasks(&["/query", "/tn", TASK]).is_ok()
}

pub fn disable() -> Result<(), String> {
    schtasks(&["/delete", "/tn", TASK, "/f"])
}

pub fn enable(exe: &Path) -> Result<(), String> {
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").map_err(|e| e.to_string())?,
        std::env::var("USERNAME").map_err(|e| e.to_string())?
    );
    // Komut satırı bayrakları yerine XML: pilde çalışma ve süre sınırı yalnızca burada ayarlanabiliyor.
    let xml = exe.with_file_name("superdpi-task.xml");
    let bytes: Vec<u8> =
        std::iter::once(0xFEFF).chain(task_xml(&exe.to_string_lossy(), &user).encode_utf16()).flat_map(u16::to_le_bytes).collect();
    std::fs::write(&xml, bytes).map_err(|e| e.to_string())?;
    let r = schtasks(&["/create", "/tn", TASK, "/xml", &xml.to_string_lossy(), "/f"]);
    let _ = std::fs::remove_file(&xml);
    r
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn task_xml(exe: &str, user: &str) -> String {
    let (exe, user) = (escape(exe), escape(user));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author">
    <UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel>
  </Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>"{exe}"</Command><Arguments>--tray</Arguments></Exec></Actions>
</Task>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escapes_path_and_user() {
        let x = task_xml(r"C:\A & B\superdpi.exe", r"PC\a<b");
        assert!(x.contains(r#"<Command>"C:\A &amp; B\superdpi.exe"</Command>"#));
        assert!(x.contains(r"<UserId>PC\a&lt;b</UserId>"));
    }
}
