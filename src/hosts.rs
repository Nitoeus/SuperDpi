//! Discord alan adı eşleme.

pub const DISCORD_DOMAINS: &[&str] = &[
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordcdn.com",
    "discord.dev",
    "discord.new",
    "discord.gift",
    "discordstatus.com",
    "dis.gd",
    "discord.co",
];

/// Ad bir Discord alan adı veya alt alan adıysa true.
pub fn is_discord(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    DISCORD_DOMAINS.iter().any(|root| {
        name == *root
            || (name.len() > root.len()
                && name.ends_with(root)
                && name.as_bytes()[name.len() - root.len() - 1] == b'.')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_roots_and_subdomains() {
        assert!(is_discord("discord.com"));
        assert!(is_discord("gateway.discord.gg"));
        assert!(is_discord("cdn.discordapp.com"));
        assert!(is_discord("abc.discord.media"));
        assert!(is_discord("DISCORD.COM."));
        assert!(is_discord("dis.gd"));
    }

    #[test]
    fn rejects_lookalikes() {
        assert!(!is_discord("notdiscord.com"));
        assert!(!is_discord("discord.com.evil.net"));
        assert!(!is_discord("google.com"));
        assert!(!is_discord(""));
        assert!(!is_discord("discord.company"));
    }
}
