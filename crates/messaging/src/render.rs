//! Render only verified content nodes. Markdown is parsed before escaping;
//! raw HTML and arbitrary URL schemes never become destination markup.
use pulldown_cmark::{Event, Parser, Tag, TagEnd};

use crate::{DisplayPart, OutboundAppMessage, SenderRenderStyle as Style};

impl Style {
    fn literal(self, s: &str) -> String {
        match self {
            Self::SingleAsterisk => Self::TelegramHtml
                .literal(s)
                .replace('*', "＊")
                .replace('_', "＿")
                .replace('`', "｀")
                .replace('~', "～"),
            Self::TelegramHtml => s
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;"),
            Self::MarkdownBold => {
                let mut out = String::new();
                for c in s.chars() {
                    if "\\`*_{}[]()#+-.!|><".contains(c) {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out
            }
            Self::Plain => s.to_owned(),
        }
    }

    fn emphasis(self, strong: bool, close: bool) -> &'static str {
        match (self, strong, close) {
            (Self::TelegramHtml, true, false) => "<b>",
            (Self::TelegramHtml, true, true) => "</b>",
            (Self::TelegramHtml, false, false) => "<i>",
            (Self::TelegramHtml, false, true) => "</i>",
            (Self::MarkdownBold, true, _) => "**",
            (Self::MarkdownBold, false, _) => "*",
            (Self::SingleAsterisk, true, _) => "*",
            (Self::SingleAsterisk, false, _) => "_",
            _ => "",
        }
    }

    fn code(self, text: &str, language: Option<&str>) -> String {
        match self {
            Self::Plain => text.to_owned(),
            Self::TelegramHtml => {
                if language.is_some() {
                    format!("<pre>{}</pre>", self.literal(text))
                } else {
                    format!("<code>{}</code>", self.literal(text))
                }
            }
            Self::MarkdownBold | Self::SingleAsterisk => {
                let mut code = if self == Self::SingleAsterisk {
                    Self::TelegramHtml.literal(text)
                } else {
                    text.to_owned()
                };
                // A vendor with fixed delimiters cannot quote literal fences.
                if code.contains('`') {
                    code = code.replace('`', "`\u{200b}");
                }
                match language {
                    Some(lang) => {
                        let label = if self == Self::MarkdownBold
                            && lang.chars().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '_' | '#')
                            }) {
                            lang
                        } else {
                            ""
                        };
                        format!("```{label}\n{code}\n```")
                    }
                    None => format!("`{code}`"),
                }
            }
        }
    }

    fn link(self, label: &str, destination: &str) -> String {
        let Ok(url) = url::Url::parse(destination) else {
            return label.to_owned();
        };
        if !matches!(url.scheme(), "https" | "http")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return label.to_owned();
        }
        let target = url
            .as_str()
            .replace('(', "%28")
            .replace(')', "%29")
            .replace('|', "%7C");
        match self {
            Self::MarkdownBold => format!("[{label}]({target})"),
            Self::SingleAsterisk => format!(
                "<{}|{}>",
                Self::TelegramHtml.literal(&target),
                label.replace('|', "｜")
            ),
            Self::TelegramHtml => format!(
                r#"<a href="{}">{label}</a>"#,
                self.literal(&target).replace('"', "&quot;")
            ),
            Self::Plain if label == target => target,
            Self::Plain => format!("{label} ({target})"),
        }
    }

    fn markdown(self, text: &str) -> String {
        let mut out = String::new();
        let mut link = None;
        let mut code = None;
        for item in Parser::new(text) {
            match item {
                Event::Start(Tag::CodeBlock(_)) => code = Some(String::new()),
                Event::End(TagEnd::CodeBlock) => {
                    if let Some(contents) = code.take() {
                        out.push_str(&self.code(&contents, Some("")));
                        out.push('\n');
                    }
                }
                Event::Start(Tag::Link { dest_url, .. }) => link = Some((out.len(), dest_url)),
                Event::End(TagEnd::Link) => {
                    if let Some((i, url)) = link.take() {
                        let label = out.split_off(i);
                        out.push_str(&self.link(&label, &url));
                    }
                }
                Event::Start(Tag::Strong) => out.push_str(self.emphasis(true, false)),
                Event::End(TagEnd::Strong) => out.push_str(self.emphasis(true, true)),
                Event::Start(Tag::Emphasis) => out.push_str(self.emphasis(false, false)),
                Event::End(TagEnd::Emphasis) => out.push_str(self.emphasis(false, true)),
                Event::Start(Tag::Item) => out.push_str("• "),
                Event::Html(s) | Event::InlineHtml(s) => out.push_str(&self.literal(&s)),
                Event::Text(s) => {
                    if let Some(block) = &mut code {
                        block.push_str(&s)
                    } else {
                        out.push_str(&self.literal(&s))
                    }
                }
                Event::Code(s) => out.push_str(&self.code(&s, None)),
                Event::End(TagEnd::Paragraph | TagEnd::Item | TagEnd::Heading(_))
                | Event::SoftBreak
                | Event::HardBreak => out.push('\n'),
                _ => {}
            }
        }
        out.trim_end_matches('\n').to_owned()
    }
}

impl OutboundAppMessage {
    pub fn rendered_body(&self, style: Style) -> String {
        let sender = style.literal(&self.sender_display.replace(['\n', '\r'], " "));
        let mut text = format!(
            "{}{}{}: ",
            style.emphasis(true, false),
            sender,
            style.emphasis(true, true)
        );
        for (i, part) in self.parts.iter().enumerate() {
            if i != 0 {
                text.push_str("\n\n");
            }
            match part {
                DisplayPart::Text(value) => text.push_str(&style.literal(value)),
                DisplayPart::Markdown(value) => text.push_str(&style.markdown(value)),
                DisplayPart::Code { language, code } => {
                    text.push_str(&style.code(code, Some(language)))
                }
                DisplayPart::Media {
                    index,
                    filename,
                    caption,
                } => {
                    if !caption.is_empty() && caption != filename {
                        text.push_str(&style.literal(caption));
                        text.push('\n');
                    }
                    let n = index + 1;
                    let marker = if *index < self.attachments.len() || self.media_caption {
                        format!("[{n}: {filename}]")
                    } else {
                        format!("[{n}: {filename} — attachment not sent]")
                    };
                    text.push_str(&style.literal(&marker));
                }
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn platform_links_and_code_are_distinct_from_text() {
        let text = Style::TelegramHtml.markdown("[A & B](https://example.org/) `<tag>`");
        assert_eq!(
            text,
            r#"<a href="https://example.org/">A &amp; B</a> <code>&lt;tag&gt;</code>"#
        );
    }
}
