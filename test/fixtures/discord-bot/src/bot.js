// Fixture: privileged intents + webhook management, no secrets.
const { Client, GatewayIntentBits } = require("discord.js");
const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.MessageContent] });
async function setup(channel) { await channel.createWebhook({ name: "hook" }); }
client.login(process.env.DISCORD_TOKEN);
void setup;
