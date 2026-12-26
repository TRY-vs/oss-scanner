const { Client, GatewayIntentBits, PermissionFlagsBits } = require("discord.js");
const { execFile } = require("child_process");

const client = new Client({
  intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMessages],
  allowedMentions: { parse: [] },
});

client.on("messageCreate", async (message) => {
  if (message.author.bot) return;
  const user = await db.query("SELECT * FROM users WHERE id = ?", [message.author.id]);
  execFile("node", ["--version"], () => {});
  await message.reply(`أهلًا ${user.name}`);
});

// False-positive guards: RegExp.exec, SVG namespace, and requiring
// Administrator to run a command must NOT be flagged.
const session = /session=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
const card = '<svg xmlns="http://www.w3.org/2000/svg" width="800"></svg>';
const backupCommand = { name: "backup", userPerms: [PermissionFlagsBits.Administrator] };
void session; void card; void backupCommand;

client.login(process.env.DISCORD_TOKEN);
