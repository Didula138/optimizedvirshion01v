import { readFileSync } from "node:fs";
import { describe, it, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  initializeTestEnvironment,
  assertSucceeds,
  assertFails,
} from "@firebase/rules-unit-testing";
import {
  doc,
  getDoc,
  setDoc,
  updateDoc,
  deleteDoc,
  collection,
  collectionGroup,
  query,
  where,
  orderBy,
  limit,
  getDocs,
  writeBatch,
} from "firebase/firestore";

const PROJECT_ID = "gen-lang-client-0924254363";
const RULES_PATH = "./firestore.rules";

let testEnv;

describe("D messenger Firestore Security Rules", () => {
  before(async () => {
    testEnv = await initializeTestEnvironment({
      projectId: PROJECT_ID,
      firestore: {
        rules: readFileSync(RULES_PATH, "utf8"),
        host: "127.0.0.1",
        port: 8085,
      },
    });
  });

  after(async () => {
    if (testEnv) {
      await testEnv.cleanup();
    }
  });

  beforeEach(async () => {
    await testEnv.clearFirestore();
  });

  it("denies unauthenticated reads and writes on private collections", async () => {
    const anonDb = testEnv.unauthenticatedContext().firestore();
    await assertFails(getDoc(doc(anonDb, "users", "alice")));
    await assertFails(getDoc(doc(anonDb, "public_profiles", "alice")));
    await assertFails(getDoc(doc(anonDb, "chats", "alice_bob")));
    await assertFails(getDoc(doc(anonDb, "statuses", "s1")));
    await assertFails(getDoc(doc(anonDb, "calls", "c1")));
    await assertFails(
      setDoc(doc(anonDb, "users", "alice"), { uid: "alice", name: "Alice" })
    );
  });

  it("enforces owner-only access on /users, /accounts, /user_settings and blocks password field", async () => {
    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    const bobDb = testEnv.authenticatedContext("bob").firestore();

    await assertSucceeds(
      setDoc(doc(aliceDb, "users", "alice"), {
        uid: "alice",
        name: "Alice",
        email: "alice@example.com",
        username: "alice",
        isOnline: true,
        lastSeen: 1000,
      })
    );

    // Owner read and allowed update succeed
    await assertSucceeds(getDoc(doc(aliceDb, "users", "alice")));
    await assertSucceeds(
      updateDoc(doc(aliceDb, "users", "alice"), { chatTheme: "midnight" })
    );

    // Plaintext password field is strictly rejected
    await assertFails(
      setDoc(doc(aliceDb, "users", "alice"), {
        uid: "alice",
        name: "Alice",
        password: "secret",
      })
    );

    // Cross-user read, update, and collection list are denied
    await assertFails(getDoc(doc(bobDb, "users", "alice")));
    await assertFails(
      updateDoc(doc(bobDb, "users", "alice"), { name: "Hacked" })
    );
    await assertFails(getDocs(collection(aliceDb, "users")));

    // Owner-only secondary accounts & settings
    await assertSucceeds(
      setDoc(doc(aliceDb, "users", "alice", "accounts", "sec_1"), {
        uid: "sec_1",
        name: "Work Alice",
        ownerUid: "alice",
        accountType: "SECONDARY_ACCOUNT",
      })
    );
    await assertFails(
      getDocs(collection(bobDb, "users", "alice", "accounts"))
    );
    await assertSucceeds(
      setDoc(doc(aliceDb, "user_settings", "alice"), { chatTheme: "amoled" })
    );
    await assertFails(getDoc(doc(bobDb, "user_settings", "alice")));
  });

  it("allows authenticated O(1) lookup on /public_profiles and /usernames without PII", async () => {
    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    const bobDb = testEnv.authenticatedContext("bob").firestore();

    await assertSucceeds(
      setDoc(doc(aliceDb, "public_profiles", "alice"), {
        uid: "alice",
        name: "Alice",
        username: "alice",
        usernameLower: "alice",
        isOnline: true,
        lastSeen: 1000,
      })
    );
    await assertSucceeds(
      setDoc(doc(aliceDb, "usernames", "alice"), {
        uid: "alice",
        name: "Alice",
        username: "alice",
        usernameLower: "alice",
      })
    );

    // Reject PII on public collections
    await assertFails(
      setDoc(doc(aliceDb, "public_profiles", "alice"), {
        uid: "alice",
        name: "Alice",
        email: "alice@example.com",
      })
    );

    // Other authenticated users can get by exact ID, cannot list usernames or overwrite
    await assertSucceeds(getDoc(doc(bobDb, "public_profiles", "alice")));
    await assertSucceeds(getDoc(doc(bobDb, "usernames", "alice")));
    await assertFails(getDocs(collection(bobDb, "usernames")));
    await assertFails(
      updateDoc(doc(bobDb, "public_profiles", "alice"), { name: "Bob" })
    );
  });

  it("scopes chats, batched messages, reactions/read receipts, and collectionGroup purge to members only", async () => {
    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    const eveDb = testEnv.authenticatedContext("eve").firestore();

    const chatId = "alice_bob";
    const msgId = "msg_1";

    // Batched chat + message + fcm_notification write succeeds
    const batch = writeBatch(aliceDb);
    batch.set(doc(aliceDb, "chats", chatId), {
      chatId,
      members: ["alice", "bob"],
      lastMessage: "Hello Bob",
      lastMessageTime: 2000,
      isGroup: false,
    });
    batch.set(doc(aliceDb, "chats", chatId, "messages", msgId), {
      messageId: msgId,
      chatId,
      senderId: "alice",
      senderName: "Alice",
      memberUids: ["alice", "bob"],
      text: "Hello Bob",
      timestamp: 2000,
      status: "SENT",
      expiresAt: 1000,
      reactions: {},
    });
    batch.set(doc(aliceDb, "fcm_notifications", msgId), {
      notificationId: msgId,
      recipientId: "bob",
      senderId: "alice",
      senderName: "Alice",
      text: "Hello Bob",
      chatId,
      timestamp: 2000,
    });
    await assertSucceeds(batch.commit());

    // Member can query paginated chats & messages & mark read
    await assertSucceeds(
      getDocs(
        query(
          collection(bobDb, "chats"),
          where("members", "array-contains", "bob"),
          orderBy("lastMessageTime", "desc"),
          limit(30)
        )
      )
    );
    await assertSucceeds(
      getDocs(
        query(
          collection(bobDb, "chats", chatId, "messages"),
          where("memberUids", "array-contains", "bob"),
          orderBy("timestamp", "desc"),
          limit(50)
        )
      )
    );
    await assertSucceeds(
      updateDoc(doc(bobDb, "chats", chatId, "messages", msgId), {
        status: "READ",
        reactions: { bob: "👍" },
      })
    );

    // Non-member (Eve) is completely blocked
    await assertFails(getDoc(doc(eveDb, "chats", chatId)));
    await assertFails(getDoc(doc(eveDb, "chats", chatId, "messages", msgId)));
    await assertFails(
      setDoc(doc(eveDb, "chats", chatId, "messages", "msg_eve"), {
        messageId: "msg_eve",
        chatId,
        senderId: "eve",
        memberUids: ["alice", "bob", "eve"],
        text: "Intrusion",
        timestamp: 3000,
      })
    );

    // Scoped collectionGroup purge query succeeds for member, fails unscoped or for Eve
    await assertSucceeds(
      getDocs(
        query(
          collectionGroup(aliceDb, "messages"),
          where("memberUids", "array-contains", "alice"),
          where("expiresAt", ">", 0),
          where("expiresAt", "<=", 5000),
          limit(100)
        )
      )
    );
    await assertFails(
      getDocs(
        query(collectionGroup(eveDb, "messages"), where("expiresAt", ">", 0))
      )
    );
  });

  it("enforces visibleTo scoping on statuses and participant-only rules on calls + audio_stream", async () => {
    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    const eveDb = testEnv.authenticatedContext("eve").firestore();

    await assertSucceeds(
      setDoc(doc(aliceDb, "statuses", "st_1"), {
        statusId: "st_1",
        userId: "alice",
        userName: "Alice",
        text: "Good morning",
        timestamp: 5000,
        visibleTo: ["alice", "bob"],
      })
    );

    await assertSucceeds(
      getDocs(
        query(
          collection(bobDb, "statuses"),
          where("visibleTo", "array-contains", "bob"),
          where("timestamp", ">=", 1000),
          orderBy("timestamp", "desc"),
          limit(50)
        )
      )
    );
    await assertFails(getDoc(doc(eveDb, "statuses", "st_1")));
    await assertFails(deleteDoc(doc(bobDb, "statuses", "st_1")));

    // Call signaling + audio_stream
    await assertSucceeds(
      setDoc(doc(aliceDb, "calls", "call_1"), {
        callId: "call_1",
        callerId: "alice",
        receiverId: "bob",
        status: "ringing",
        timestamp: 6000,
      })
    );
    await assertSucceeds(
      updateDoc(doc(bobDb, "calls", "call_1"), { status: "connected" })
    );
    await assertFails(getDoc(doc(eveDb, "calls", "call_1")));

    await assertSucceeds(
      setDoc(doc(aliceDb, "calls", "call_1", "audio_stream", "alice"), {
        senderId: "alice",
        seq: 1,
        data: "YWJj",
        volume: 0.5,
        timestamp: 6100,
      })
    );
    await assertSucceeds(
      getDoc(doc(bobDb, "calls", "call_1", "audio_stream", "alice"))
    );
    await assertFails(
      getDoc(doc(eveDb, "calls", "call_1", "audio_stream", "alice"))
    );
    await assertFails(
      setDoc(doc(bobDb, "calls", "call_1", "audio_stream", "alice"), {
        senderId: "bob",
        seq: 2,
        data: "YWJj",
        timestamp: 6200,
      })
    );
  });

  it("allows single-doc get on version_control/update and denies listing or client writes", async () => {
    await testEnv.withSecurityRulesDisabled(async (ctx) => {
      await setDoc(doc(ctx.firestore(), "version_control", "update"), {
        latestVersion: "2.0.0",
        versionCode: 2,
      });
    });

    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    await assertSucceeds(getDoc(doc(aliceDb, "version_control", "update")));
    await assertFails(getDocs(collection(aliceDb, "releases")));
    await assertFails(
      setDoc(doc(aliceDb, "version_control", "update"), {
        latestVersion: "9.9.9",
      })
    );
  });
});
