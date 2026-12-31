/**
 * Sec-Pulse Discord Interactions Worker (Cloudflare Workers - Zero Dependencies)
 *
 * Handles interactive buttons under every Sec-Pulse Discord alert:
 *   - [✅ Mark Read]      -> dims & collapses the card to 1 clean read line
 *   - [🔖 Save to Notion] -> saves the intel card to your Notion "Sec-Pulse Intel" DB
 *
 * Required Cloudflare Worker Secrets (Settings -> Variables and Secrets):
 *   - DISCORD_PUBLIC_KEY  : From Discord Developer Portal -> General Information
 *   - NOTION_TOKEN        : From https://www.notion.so/profile/integrations (secret_... or ntn_...)
 *   - NOTION_DATABASE_ID  : 447f4bd18dc181c0be47ebe10445cea2
 */

const NOTION_VERSION = "2022-06-28";

const CATEGORY_COLORS = {
  CVE: 0xe74c3c,
  NEWS: 0x3498db,
  PODCAST: 0x2ecc71,
  VIDEO: 0x9b59b6,
  TOOL: 0xf39c12,
};

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function verifyDiscordSignature(request, bodyText, publicKeyHex) {
  const signature = request.headers.get("X-Signature-Ed25519");
  const timestamp = request.headers.get("X-Signature-Timestamp");
  if (!signature || !timestamp || !publicKeyHex) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      hexToBytes(publicKeyHex),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const message = new TextEncoder().encode(timestamp + bodyText);
    return await crypto.subtle.verify("Ed25519", key, hexToBytes(signature), message);
  } catch {
    return false;
  }
}

function parseEmbedMetadata(embed) {
  const rawTitle = (embed.title || "Untitled").replace(/^✅ \[READ\]\s*/, "").trim();
  const url = embed.url || "";
  const desc = embed.description || "";

  // Author format: "Source  •  Topic  •  🔴 8/10 High"
  const authorParts = (embed.author?.name || "").split("•").map((s) => s.trim());
  const source = (authorParts[0] || "Sec-Pulse").replace(/,/g, " ").slice(0, 90);
  const topicLabel = authorParts[1] || "";
  const scoreMatch = (embed.author?.name || "").match(/(\d{1,2})\/10/);
  const score = scoreMatch ? parseInt(scoreMatch[1], 10) : 7;

  // Footer format: "Sec-Pulse • CVE"
  const footerText = embed.footer?.text || "";
  const catMatch = footerText.match(/Sec-Pulse\s*•\s*([A-Z]+)/);
  const validCats = new Set(["NEWS", "CVE", "PODCAST", "VIDEO", "TOOL"]);
  const category = catMatch && validCats.has(catMatch[1]) ? catMatch[1] : "NEWS";

  // Extract CVEs, Affected, MITRE, Takeaway from description
  const cves = [...new Set((desc.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).map((c) => c.toUpperCase()))];
  const affectedMatch = desc.match(/🎯 \*\*Affected:\*\*\s*(.+)/);
  const affected = affectedMatch ? affectedMatch[1].trim() : "";
  const mitreLine = desc.match(/⚔️ \*\*MITRE:\*\*\s*(.+)/);
  const mitre = mitreLine ? mitreLine[1].replace(/`/g, "").trim() : "";
  const takeawayMatch = desc.match(/> 💡 \*\*Takeaway:\*\*\s*(.+)/);
  const takeaway = takeawayMatch ? takeawayMatch[1].trim() : "";

  const bullets = desc
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.startsWith("•"))
    .map((l) => l.replace(/^•\s*/, "").trim())
    .filter(Boolean);

  return { rawTitle, url, source, topicLabel, score, category, cves, affected, mitre, takeaway, bullets };
}

function mapAngles(topicLabel, rawTitle) {
  const hay = `${topicLabel} ${rawTitle}`.toLowerCase();
  const angles = [];
  if (/(osint|recon|geolocation|bellingcat|citizen lab)/.test(hay)) angles.push("Recon / OSINT");
  if (/(cloud|aws|azure|gcp|kubernetes|identity|sso|oauth|iam)/.test(hay)) angles.push("Cloud / Identity");
  if (/(priv|lpe|escalation|root|kernel|uac)/.test(hay)) angles.push("PrivEsc");
  if (/(evasion|edr|bypass|bootkit|fileless|stealth|c2)/.test(hay)) angles.push("Defense Evasion");
  if (/(rce|initial access|exploit|zero-day|cve|auth bypass|web|appsec|ssrf|xss)/.test(hay)) angles.push("Initial Access");
  if (/(active directory|lateral|kerberos|smb|ad |domain)/.test(hay)) angles.push("Lateral Movement");
  if (/(phish|social|impersonat)/.test(hay)) angles.push("Social Engineering");
  if (/(ai |llm|agentic|prompt|model)/.test(hay)) angles.push("AI / Agentic");
  if (angles.length === 0) angles.push("Trend / Intel");
  return angles.slice(0, 3).map((name) => ({ name }));
}

function updateButtonState(components, targetId, { label, style, disabled, newId = undefined }) {
  return (components || []).map((row) => ({
    ...row,
    components: (row.components || []).map((btn) =>
      btn.custom_id === targetId
        ? {
            ...btn,
            custom_id: newId ?? btn.custom_id,
            label: label ?? btn.label,
            style: style ?? btn.style,
            disabled: disabled ?? btn.disabled,
          }
        : btn
    ),
  }));
}

async function saveEmbedToNotion(embed, env) {
  const meta = parseEmbedMetadata(embed);
  const today = new Date().toISOString().slice(0, 10);

  const properties = {
    Topic: { title: [{ text: { content: meta.rawTitle.slice(0, 200) } }] },
    Source: { select: { name: meta.source } },
    Category: { select: { name: meta.category } },
    Angle: { multi_select: mapAngles(meta.topicLabel, meta.rawTitle) },
    Score: { number: meta.score },
    Date: { date: { start: today } },
    Action: { status: { name: "Captured" } },
  };
  if (meta.url) properties.Link = { url: meta.url };
  if (meta.takeaway) properties.Takeaway = { rich_text: [{ text: { content: meta.takeaway.slice(0, 1800) } }] };
  if (meta.cves.length) properties.CVEs = { rich_text: [{ text: { content: meta.cves.join(", ") } }] };
  if (meta.mitre) properties["MITRE ATT&CK"] = { rich_text: [{ text: { content: meta.mitre.slice(0, 500) } }] };

  /** @type {any[]} */
  const children = [];

  if (meta.takeaway) {
    children.push({
      object: "block",
      type: "callout",
      callout: {
        icon: { emoji: "💡" },
        rich_text: [{ type: "text", text: { content: meta.takeaway.slice(0, 1800) } }],
      },
    });
  }

  if (meta.bullets.length > 0) {
    children.push({
      object: "block",
      type: "heading_3",
      heading_3: { rich_text: [{ type: "text", text: { content: "Key Points" } }] },
    });
    for (const b of meta.bullets) {
      children.push({
        object: "block",
        type: "bulleted_list_item",
        bulleted_list_item: { rich_text: [{ type: "text", text: { content: b.slice(0, 1900) } }] },
      });
    }
  }

  if (meta.affected || meta.cves.length || meta.mitre) {
    children.push({
      object: "block",
      type: "heading_3",
      heading_3: { rich_text: [{ type: "text", text: { content: "Technical Context" } }] },
    });
    if (meta.affected) {
      children.push({
        object: "block",
        type: "bulleted_list_item",
        bulleted_list_item: { rich_text: [{ type: "text", text: { content: `Affected: ${meta.affected}` } }] },
      });
    }
    if (meta.cves.length) {
      children.push({
        object: "block",
        type: "bulleted_list_item",
        bulleted_list_item: { rich_text: [{ type: "text", text: { content: `CVEs: ${meta.cves.join(", ")}` } }] },
      });
    }
    if (meta.mitre) {
      children.push({
        object: "block",
        type: "bulleted_list_item",
        bulleted_list_item: { rich_text: [{ type: "text", text: { content: `MITRE ATT&CK: ${meta.mitre}` } }] },
      });
    }
  }

  if (meta.url) {
    children.push({
      object: "block",
      type: "bookmark",
      bookmark: { url: meta.url },
    });
  }

  children.push(
    {
      object: "block",
      type: "heading_3",
      heading_3: { rich_text: [{ type: "text", text: { content: "Follow-Up" } }] },
    },
    {
      object: "block",
      type: "to_do",
      to_do: { rich_text: [{ type: "text", text: { content: "Read full write-up / inspect repo" } }], checked: false },
    },
    {
      object: "block",
      type: "to_do",
      to_do: { rich_text: [{ type: "text", text: { content: "Add useful TTPs / notes to playbook" } }], checked: false },
    }
  );

  const resp = await fetch("https://api.notion.com/v1/pages", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.NOTION_TOKEN}`,
      "Notion-Version": NOTION_VERSION,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      parent: { database_id: env.NOTION_DATABASE_ID },
      properties,
      children,
    }),
  });

  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Notion ${resp.status}: ${errText.slice(0, 200)}`);
  }
}

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "POST") {
      return new Response("Sec-Pulse Interactions Worker OK", { status: 200 });
    }

    const bodyText = await request.text();
    const isValid = await verifyDiscordSignature(request, bodyText, env.DISCORD_PUBLIC_KEY);
    if (!isValid) {
      return new Response("Invalid request signature", { status: 401 });
    }

    const interaction = JSON.parse(bodyText);

    // 1. Discord Endpoint Verification PING
    if (interaction.type === 1) {
      return Response.json({ type: 1 });
    }

    // 2. Button Clicks (MESSAGE_COMPONENT)
    if (interaction.type === 3) {
      const customId = interaction.data?.custom_id;
      const msg = interaction.message || {};
      const embed = (msg.embeds || [])[0];
      if (!embed) {
        return Response.json({ type: 4, data: { content: "No embed found.", flags: 64 } });
      }

      // === Button: Mark Read (toggleable!) ===
      if (customId === "secpulse:read") {
        const meta = parseEmbedMetadata(embed);
        const updatedEmbed = {
          ...embed,
          title: `✅ [READ] ${meta.rawTitle}`.slice(0, 256),
          color: 0x2f3136, // Subtle dark gray
        };
        const updatedComponents = updateButtonState(msg.components, "secpulse:read", {
          newId: "secpulse:unread",
          label: "↩️ Mark Unread",
          style: 2,
          disabled: false,
        });

        return Response.json({
          type: 7, // UPDATE_MESSAGE
          data: {
            content: "", // Clear any @here ping
            embeds: [updatedEmbed],
            components: updatedComponents,
          },
        });
      }

      // === Button: Undo Read -> Mark Unread ===
      if (customId === "secpulse:unread") {
        const meta = parseEmbedMetadata(embed);
        const restoredColor =
          meta.score >= 9 ? 0xe74c3c : CATEGORY_COLORS[meta.category] || 0x3498db;
        const updatedEmbed = {
          ...embed,
          title: meta.rawTitle.slice(0, 256),
          color: restoredColor,
        };
        const updatedComponents = updateButtonState(msg.components, "secpulse:unread", {
          newId: "secpulse:read",
          label: "✅ Mark Read",
          style: 2,
          disabled: false,
        });

        return Response.json({
          type: 7, // UPDATE_MESSAGE
          data: {
            embeds: [updatedEmbed],
            components: updatedComponents,
          },
        });
      }

      // === Button: Save to Notion ===
      if (customId === "secpulse:notion") {
        if (!env.NOTION_TOKEN || !env.NOTION_DATABASE_ID) {
          return Response.json({
            type: 4,
            data: { content: "⚠️ Notion is not configured on this worker yet.", flags: 64 },
          });
        }

        // Immediately show "Saving..." then complete Notion API call in background
        const savingComponents = updateButtonState(msg.components, "secpulse:notion", {
          label: "⏳ Saving...",
          style: 2,
          disabled: true,
        });

        ctx.waitUntil(
          (async () => {
            const webhookBase = `https://discord.com/api/v10/webhooks/${interaction.application_id}/${interaction.token}/messages/@original`;
            try {
              await saveEmbedToNotion(embed, env);
              const savedComponents = updateButtonState(msg.components, "secpulse:notion", {
                label: "✅ Saved to Notion",
                style: 3, // Green Success
                disabled: true,
              });
              await fetch(webhookBase, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ components: savedComponents }),
              });
            } catch (err) {
              const retryComponents = updateButtonState(msg.components, "secpulse:notion", {
                label: "❌ Retry Notion",
                style: 4, // Red Danger
                disabled: false,
              });
              await fetch(webhookBase, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ components: retryComponents }),
              });
              console.error("Notion save error:", err);
            }
          })()
        );

        return Response.json({
          type: 7, // UPDATE_MESSAGE
          data: { components: savingComponents },
        });
      }
    }

    return Response.json({ type: 4, data: { content: "Unknown interaction.", flags: 64 } });
  },
};
