import express, { Request } from 'express';
import fs from 'fs/promises';
import crypto from 'node:crypto';
import { KOReaderSyncData } from './kosync_types';

let SPECIALCMD_CONFIRM_CODE: string = crypto.randomBytes(3).toString('hex');

interface KosynodeUserRecord {
  username: string,
  pass_hash: string,
  salt: string,
  syncs: Record<string, KOReaderSyncData>,
  createdAt: number,
  lastLoginAt: number,
  lastSyncFrom: string,
  knownDevices: string[]
}

interface KosynodeDatabase {
  users: Record<string, KosynodeUserRecord>
}

let DATABASE: KosynodeDatabase = {
  users: {}
};

async function loadDatabase(): Promise<void> {
  console.log("Loading the database from disk...");
  try {
    let contents = await fs.readFile("./kosynode_db.json");
    DATABASE = JSON.parse(contents.toString()) as KosynodeDatabase;
  } catch (err) {
    console.warn(`Starting with an empty database! Got the below error when trying to open:\n${err}`);
    await saveDatabase();
  }
  console.log("Database loaded!");
}

async function saveDatabase(): Promise<void> {
  console.log("Saving the database...");
  try {
    await fs.writeFile("./kosynode_db.json", JSON.stringify(DATABASE, null, 2));
  } catch (err) {
    console.error(`Failed to save the database! Got the below error when trying to save:\n${err}`);
    process.exit(1); // this is fatal
  }
  console.log("Saved!");
}

function hashPasswordWithSalt(password: string, salt: string) {
  return crypto.createHash("sha512").update(password + salt).digest('hex');
}

loadDatabase();

function userSummaryCensored(user: KosynodeUserRecord): string {
  let userDataCopy = JSON.parse(JSON.stringify(user));
  userDataCopy["pass_hash"] = "[REDACTED]";
  userDataCopy["salt"] = "[REDACTED]";
  userDataCopy["syncs"] = `(${Object.keys(userDataCopy["syncs"]).length} entries)`;
  return JSON.stringify(userDataCopy, null, 2);
}

function processSpecialInput(text: string): string {
  let args = text.substring(1).split(" ");
  let cmd = args.shift();
  switch (cmd) {
    case "sniff":
      if (!DATABASE.users[args[0]]) {
        return `No such user.`;
      }
      return `User information:\n${userSummaryCensored(DATABASE.users[args[0]])}`;
    case "deluser":
      if (!DATABASE.users[args[0]]) {
        return `No such user.`;
      } else if (args[1] !== SPECIALCMD_CONFIRM_CODE) {
        SPECIALCMD_CONFIRM_CODE = crypto.randomBytes(3).toString('hex');
        return `Are you sure? Repeat the command with confirm code ${SPECIALCMD_CONFIRM_CODE} to complete your action.`;
      } else {
        delete DATABASE.users[args[0]];
        saveDatabase();
        return `Deletion request completed.`;
      }
  }
  return `Command parser returned no value.\n\n(Command text received: "${text}")`;
}

const app = express();

app.use(express.json());

app.post("/users/create", async (req, res) => {
  if (!req.body || !req.body['username'] || !req.body['password']) {
    res.status(400);
    return res.end("400 Bad Request");
  }
  let username = req.body['username'];
  if (DATABASE.users.hasOwnProperty(username)) {
    res.status(402);
    return res.json({
      code: 2002,
      message: "Invalid username."
    });
  }
  let salt = Buffer.from(crypto.randomBytes(32)).toString('base64');
  let hash = hashPasswordWithSalt(req.body['password'], salt);
  DATABASE.users[username] = {
    username,
    pass_hash: hash,
    salt,
    syncs: {},
    createdAt: Date.now(),
    lastLoginAt: Date.now(),
    knownDevices: [],
    lastSyncFrom: ""
  }
  await saveDatabase();
  console.log(`Created a new user: ${username}`);
  res.status(201);
  res.json({
    username
  });
});

function validateCredentials(req: Request): boolean {
  try {
    if (!req.headers['x-auth-user'] || !req.headers['x-auth-key']) {
      return false;
    }
    let username = req.headers['x-auth-user'].toString();
    console.log(`Processing login attempt from ${username}...`);
    if (!DATABASE.users.hasOwnProperty(username)) {
      console.log(`Login for ${username} rejected: No such user exists in the database.`);
      return false;
    }
    let user = DATABASE.users[username];
    let salt = user.salt;
    let expected_hash = user.pass_hash;
    let password = req.headers['x-auth-key'].toString();
    let result_hash = hashPasswordWithSalt(password, salt);
    if (result_hash !== expected_hash) {
      console.log(`Login for ${username} rejected: Incorrect password for user.`);
      return false;
    }
    console.log(`User ${username} has authenticated successfully!`);
    user.lastLoginAt = Date.now();
    return true; 
  } catch (err) {
    console.warn(`Error in validateCredentials: ${err}`);
    return false;
  }
}

app.get("/users/auth", (req, res) => {
  if (req.headers['x-auth-user'] && req.headers['x-auth-user'][0] == "$") {
    res.status(401);
    return res.json({
      code: 2001,
      message: processSpecialInput(req.headers['x-auth-user'].toString())
    })
  }
  let authorized = validateCredentials(req);
  if (authorized) {
    res.json({
      "authorized": "OK"
    });    
  } else {
    res.status(401);
    return res.json({
      code: 2001,
      message: "Invalid username or password."
    });
  }
});

app.put("/syncs/progress", async (req, res) => {
  if (!req.body || typeof req.body !== "object") {
    res.status(400);
    return res.end("400 Bad Request");
  }
  let authorized = validateCredentials(req);
  if (!authorized) {
    res.status(401);
    return res.json({
      code: 2001,
      message: "Unauthorized"
    });
  }
  let user = DATABASE.users[req.headers['x-auth-user']!.toString()];
  let incomingRecord = req.body as KOReaderSyncData;
  incomingRecord.timestamp = Math.floor(Date.now() / 1000);
  user.syncs[incomingRecord.document] = incomingRecord;
  if (!user.knownDevices.includes(incomingRecord.device)) {
    user.knownDevices.push(incomingRecord.device);
  }
  user.lastSyncFrom = incomingRecord.device;
  await saveDatabase();
  console.log(`Saved document ${incomingRecord.document} progress for user ${user.username}.`);
  res.json({
    timestamp: incomingRecord.timestamp,
    document: incomingRecord.document
  });
});

app.get("/syncs/progress/:documentID", (req, res) => {
  let authorized = validateCredentials(req);
  if (!authorized) {
    res.status(401);
    return res.json({
      code: 2001,
      message: "Unauthorized"
    });
  }
  let user = DATABASE.users[req.headers['x-auth-user']!.toString()];
  if (!user.syncs[req.params["documentID"]]) {
    return res.json({});
  }
  console.log(`Served document ${req.params["documentID"]} progress for user ${user.username}.`);
  res.json(user.syncs[req.params["documentID"]]);
});

app.get("/", (req, res) => {
  let bookCount = 0;
  for (const user in DATABASE.users) {
    bookCount += Object.keys(DATABASE.users[user].syncs).length;
  }
  res.end(`KosyNode Server, a re-implementation of the KOReader Sync Server in NodeJS.\n\nCurrently saving the progress of ${bookCount} books across ${Object.keys(DATABASE.users).length} users.`);
})

setInterval(saveDatabase, 300000);

app.listen(7222);