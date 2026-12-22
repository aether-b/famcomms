const $ = (selector) => document.querySelector(selector);
const state = {
  user: null, rooms: [], families: [], roomId: null, socket: null,
  inviteToken: null, resetToken: null, verifyToken: null, registrationToken: null,
  forgotMode: false, familyCodeMode: false,
  messageCursor: null, loadingOlder: false,
  searchGeneration: 0, searchTerm: "", searchCursor: null,
  pins: new Set(), pinsLoaded: false, pinsGeneration: 0
};

function showView(name) {
  for (const id of ["auth-view", "join-view", "chat-view", "admin-view"]) {
    $(`#${id}`).classList.toggle("hidden", id !== name);
  }
  $("#logout").classList.toggle("hidden", name === "auth-view" || name === "join-view");
  if (name === "chat-view") refreshReadObservers();
}

async function request(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers ?? {}) }
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error ?? "Request failed.");
  return body;
}

async function uploadImage(url, file) {
  const form = new FormData();
  form.append("image", file);
  const response = await fetch(url, { method: "POST", body: form });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error ?? "Image upload failed.");
  return body;
}

function escapeText(element, value) {
  element.textContent = value;
  return element;
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  $("#theme-select").value = theme;
}

function formatTime(value) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "short" }).format(new Date(value));
}

function renderRichText(element, value) {
  const pattern = /(https?:\/\/[^\s]+|\bwww\.[^\s]+|\*\*[^*]+\*\*|\*[^*]+\*)/gi;
  let offset = 0;
  for (const match of value.matchAll(pattern)) {
    if (match.index > offset) element.append(document.createTextNode(value.slice(offset, match.index)));
    const token = match[0];
    if (token.startsWith("**") && token.endsWith("**")) {
      const strong = document.createElement("strong");
      strong.textContent = token.slice(2, -2);
      element.append(strong);
    } else if (token.startsWith("*") && token.endsWith("*")) {
      const emphasis = document.createElement("em");
      emphasis.textContent = token.slice(1, -1);
      element.append(emphasis);
    } else {
      const link = document.createElement("a");
      const trailing = token.match(/[),.!?]+$/)?.[0] ?? "";
      const address = trailing ? token.slice(0, -trailing.length) : token;
      link.href = /^www\./i.test(address) ? `https://${address}` : address;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = address;
      element.append(link);
      if (trailing) element.append(document.createTextNode(trailing));
    }
    offset = match.index + token.length;
  }
  if (offset < value.length) element.append(document.createTextNode(value.slice(offset)));
}

function createMessageElement(message) {
  const article = document.createElement("article");
  article.className = `message${message.userId === state.user.id ? " mine" : ""}`;
  article.dataset.messageId = message.id;
  article.dataset.authorId = message.userId;
  article.readers = message.readers ?? [];
  const meta = document.createElement("div");
  meta.className = "message-meta";
  const authorGroup = document.createElement("div");
  authorGroup.className = "message-author";
  if (message.avatarUrl) {
    const avatar = document.createElement("img");
    avatar.className = "avatar";
    avatar.src = message.avatarUrl;
    avatar.alt = `${message.displayName}'s profile picture`;
    authorGroup.append(avatar);
  }
  const author = document.createElement("strong");
  author.textContent = message.displayName;
  authorGroup.append(author);
  if (message.isGuest) {
    const badge = document.createElement("span");
    badge.className = "guest-badge";
    badge.textContent = "Unregistered";
    authorGroup.append(badge);
  }
  const details = document.createElement("div");
  details.className = "message-details";
  const time = document.createElement("span");
  time.textContent = formatTime(message.createdAt);
  details.append(time);
  if (message.ipAddress) {
    const privateIp = message.ipAddress === "127.0.0.1"
      || message.ipAddress === "::1"
      || message.ipAddress.startsWith("10.")
      || /^172\.(1[6-9]|2\d|3[01])\./.test(message.ipAddress)
      || message.ipAddress.startsWith("192.168.")
      || message.ipAddress.startsWith("169.254.")
      || /^f[cd]/i.test(message.ipAddress);
    const ip = document.createElement(privateIp ? "span" : "a");
    ip.className = "ip-link";
    ip.textContent = message.ipAddress;
    if (!privateIp) {
      ip.href = `https://ipinfo.io/${encodeURIComponent(message.ipAddress)}`;
      ip.target = "_blank";
      ip.rel = "noopener noreferrer";
      ip.title = "View IP geolocation";
    } else {
      ip.title = "Private/network address; public client IP requires a trusted reverse proxy";
    }
    details.append(ip);
  }
  meta.append(authorGroup, details);
  const body = document.createElement("p");
  renderRichText(body, message.body ?? "");
  article.append(meta, body);
  if (message.imageUrl) {
    const image = document.createElement("img");
    image.className = "message-image";
    image.src = message.imageUrl;
    image.alt = `Image shared by ${message.displayName}`;
    image.loading = "lazy";
    article.append(image);
  }
  const receipts = document.createElement("small");
  receipts.className = "read-receipts";
  article.append(receipts);
  updateReadReceipts(article);
  if (!state.user.isFamilyCode) {
    const pin = document.createElement("button");
    pin.type = "button";
    pin.className = "secondary pin-button";
    pin.addEventListener("click", async () => {
      const roomId = state.roomId;
      pin.disabled = true;
      try {
        await request(`/api/rooms/${roomId}/pins/${message.id}`, {
          method: state.pins.has(message.id) ? "DELETE" : "PUT"
        });
        if (state.roomId === roomId) await loadPins();
      } catch (error) {
        window.alert(error.message);
      } finally {
        if (state.roomId === roomId) updatePinButton(article);
      }
    });

    article.append(pin);
    updatePinButton(article);
  }
  return article;
}

function updatePinButton(article) {
  const button = article.querySelector(".pin-button");
  if (!button) return;
  const pinned = state.pins.has(article.dataset.messageId);
  button.textContent = "📌";
  button.title = pinned ? "Unpin message" : "Pin message";
  button.setAttribute("aria-label", button.title);
  button.setAttribute("aria-pressed", String(pinned));
  button.disabled = !state.pinsLoaded;
}

function resetPins() {
  state.pinsGeneration += 1;
  state.pins.clear();
  state.pinsLoaded = false;
  const panel = $("#pins-panel");
  panel.classList.add("hidden");
  panel.open = false;
  for (const article of $("#pinned-messages").children) readObserver.unobserve(article);
  $("#pinned-messages").replaceChildren();
  $("#pins-status").textContent = "";
  $("#retry-pins").classList.add("hidden");
  $("#pins-summary").textContent = "Pinned messages";
}

async function loadPins() {
  const roomId = state.roomId;
  const generation = ++state.pinsGeneration;
  try {
    const data = await request(`/api/rooms/${roomId}/pins`);
    if (roomId !== state.roomId || generation !== state.pinsGeneration) return;
    state.pins = new Set(data.pins.map((message) => message.id));
    state.pinsLoaded = true;
    $("#retry-pins").classList.add("hidden");
    const list = $("#pinned-messages");
    for (const article of list.children) readObserver.unobserve(article);
    list.replaceChildren();
    for (const message of data.pins) {
      const article = createMessageElement(message);
      const label = document.createElement("small");
      label.className = "read-receipts";
      label.textContent = `Pinned by ${message.pinnedBy}`;
      article.prepend(label);
      list.append(article);
      if (!state.user.isFamilyCode) readObserver.observe(article);
    }
    $("#pins-summary").textContent = `Pinned messages (${data.pins.length})`;
    $("#pins-status").textContent = data.pins.length ? "" : "No pinned messages.";
    for (const article of document.querySelectorAll("#messages .message, #search-messages .message")) {
      updatePinButton(article);
    }
  } catch (error) {
    if (roomId === state.roomId && generation === state.pinsGeneration) {
      state.pinsLoaded = false;
      for (const article of document.querySelectorAll("#messages .message, #search-messages .message, #pinned-messages .message")) {
        updatePinButton(article);
      }
      $("#pins-status").textContent = `Unable to load pinned messages: ${error.message}`;
      $("#retry-pins").classList.remove("hidden");
      $("#pins-panel").open = true;
    }
  }
}

$("#retry-pins").addEventListener("click", () => loadPins());

function updateReadReceipts(article) {
  const receipts = article.querySelector(".read-receipts");
  receipts.textContent = article.readers.length
    ? `Read by ${article.readers.map((reader) => reader.displayName).join(", ")}`
    : "";
  if (article.readers.some((reader) => reader.id === state.user?.id)) {
    readObserver.unobserve(article);
  }
}

const pendingReads = new Set();
let readGeneration = 0;
let readTimer = null;
let readsInFlight = false;
let readsFailed = false;
const readObserver = new IntersectionObserver((entries) => {
  if (document.visibilityState !== "visible" || !document.hasFocus() ||
      $("#chat-view").classList.contains("hidden") || state.user?.isFamilyCode) return;
  for (const entry of entries) {
    const article = entry.target;
    if (entry.isIntersecting && entry.intersectionRect.width > 0 && entry.intersectionRect.height > 0 &&
        article.dataset.authorId !== state.user.id &&
        !article.readers.some((reader) => reader.id === state.user.id)) {
      pendingReads.add(article.dataset.messageId);
    }
  }
  scheduleReads();
});

function refreshReadObservers() {
  if (!state.user || state.user.isFamilyCode) return;
  for (const article of document.querySelectorAll("#messages .message, #search-messages .message, #pinned-messages .message")) {
    readObserver.unobserve(article);
    readObserver.observe(article);
  }
}

function resetReads() {
  readGeneration += 1;
  readObserver.disconnect();
  pendingReads.clear();
  clearTimeout(readTimer);
  readTimer = null;
  readsInFlight = false;
  readsFailed = false;
  $("#read-error").classList.add("hidden");
}

function scheduleReads() {
  if (!pendingReads.size || readsInFlight || readsFailed || readTimer) return;
  readTimer = setTimeout(flushReads, 150);
}

function applyReadReceipt(messageIds, reader) {
  const ids = new Set(messageIds);
  for (const article of document.querySelectorAll("#messages .message, #search-messages .message, #pinned-messages .message")) {
    if (ids.has(article.dataset.messageId) && !article.readers.some((item) => item.id === reader.id)) {
      article.readers.push(reader);
      updateReadReceipts(article);
    }
  }
}

async function flushReads() {
  readTimer = null;
  if (!pendingReads.size || readsInFlight || !state.roomId) return;
  const generation = readGeneration;
  const roomId = state.roomId;
  const reader = { id: state.user.id, displayName: state.user.displayName };
  const ids = [...pendingReads].slice(0, 100);
  for (const id of ids) pendingReads.delete(id);
  readsInFlight = true;
  try {
    await request(`/api/rooms/${roomId}/reads`, {
      method: "POST", body: JSON.stringify({ messageIds: ids })
    });
    if (generation === readGeneration) applyReadReceipt(ids, reader);
  } catch (error) {
    console.error("Unable to save read receipts:", error);
    if (generation === readGeneration) {
      for (const id of ids) pendingReads.add(id);
      readsFailed = true;
      $("#read-error").classList.remove("hidden");
    }
  } finally {
    if (generation === readGeneration) {
      readsInFlight = false;
      scheduleReads();
    }
  }
}

$("#retry-reads").addEventListener("click", () => {
  readsFailed = false;
  $("#read-error").classList.add("hidden");
  scheduleReads();
});
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") refreshReadObservers();
});
window.addEventListener("focus", refreshReadObservers);

function renderMessage(message, { prepend = false } = {}) {
  const article = createMessageElement(message);
  if (prepend) $("#messages").prepend(article);
  else $("#messages").append(article);
  if (!state.user.isFamilyCode) readObserver.observe(article);
}

function renderRooms() {
  const list = $("#room-list");
  list.replaceChildren();
  for (const room of state.rooms) {
    const row = document.createElement("div");
    row.className = "room-row";
    const button = document.createElement("button");
    button.className = `room-button${room.id === state.roomId ? " active" : ""}`;
    button.textContent = room.name;
    button.addEventListener("click", () => joinRoom(room));
    row.append(button);
    if (state.user.isAdmin && room.name !== "Sala") {
      const remove = document.createElement("button");
      remove.className = "room-delete";
      remove.type = "button";
      remove.textContent = "×";
      remove.title = `Delete ${room.name}`;
      remove.setAttribute("aria-label", `Delete ${room.name}`);
      remove.addEventListener("click", async () => {
        if (!window.confirm(`Delete "${room.name}" and its full chat history?`)) return;
        try {
          await request(`/api/rooms/${room.id}`, { method: "DELETE" });
          if (state.roomId === room.id) {
            resetReads();
            resetPins();
            resetRoomSearch();
            state.roomId = null;
            $("#messages").replaceChildren();
            $("#room-title").textContent = "Choose a room";
            $("#room-note").textContent = "Create or select a room to begin.";
            $("#message-input").disabled = true;
            $("#message-form button").disabled = true;
          }
          await loadRooms();
        } catch (error) {
          window.alert(error.message);
        }
      });
      row.append(remove);
    }
    list.append(row);
  }
}

async function loadRooms() {
  const data = await request("/api/rooms");
  state.rooms = data.rooms;
  renderRooms();
  if (!state.roomId && state.rooms[0]) await joinRoom(state.rooms[0]);
}

async function joinRoom(room) {
  resetReads();
  resetPins();
  resetRoomSearch();
  state.roomId = room.id;
  $("#pins-panel").classList.remove("hidden");
  $("#pins-status").textContent = "Loading pinned messages...";
  renderRooms();
  $("#room-title").textContent = room.name;
  $("#room-note").textContent = `Created by ${room.createdBy ?? "a member"}`;
  $("#messages").replaceChildren();
  state.messageCursor = null;
  const data = await request(`/api/rooms/${room.id}/messages`);
  if (state.roomId !== room.id) return;
  data.messages.forEach(renderMessage);
  $("#messages").scrollTop = 0;
  await loadPins();
  if (state.roomId !== room.id) return;
  state.messageCursor = data.nextCursor;
  $("#load-older-messages").classList.toggle("hidden", !state.messageCursor);
  $("#room-note").textContent = room.name === "Sala"
    ? "Sala is pinned · Plain text only; links are not allowed"
    : `Created by ${room.createdBy ?? "a member"}`;
  $("#message-image-label").classList.toggle("hidden", room.name === "Sala" || Boolean(state.user.isFamilyCode));
  $("#message-input").required = false;
  if (room.name === "Sala") $("#message-image").value = "";
  state.socket.emit("room:join", room.id);
  $("#message-input").disabled = false;
  $("#message-form button").disabled = false;
  $("#search-input").disabled = false;
  $("#search-form button").disabled = false;
  $("#message-input").focus();
}

function resetRoomSearch() {
  state.searchGeneration += 1;
  state.searchTerm = "";
  state.searchCursor = null;
  $("#search-input").value = "";
  $("#search-input").disabled = true;
  $("#search-form button").disabled = true;
  $("#search-results").classList.add("hidden");
  for (const article of $("#search-messages").children) readObserver.unobserve(article);
  $("#search-messages").replaceChildren();
  $("#more-search").classList.add("hidden");
  $("#more-search").disabled = false;
}

async function loadSearchResults({ append = false } = {}) {
  const generation = state.searchGeneration;
  const roomId = state.roomId;
  const term = state.searchTerm;
  const params = new URLSearchParams({ q: term });
  if (append && state.searchCursor) params.set("before", state.searchCursor);
  const more = $("#more-search");
  more.disabled = true;
  try {
    const data = await request(`/api/rooms/${roomId}/messages?${params}`);
    if (generation !== state.searchGeneration || roomId !== state.roomId) return;
    const results = $("#search-messages");
    if (!append) {
      for (const article of results.children) readObserver.unobserve(article);
      results.replaceChildren();
    }
    for (const message of data.messages) {
      const article = createMessageElement(message);
      results.append(article);
      if (!state.user.isFamilyCode) readObserver.observe(article);
    }
    state.searchCursor = data.nextCursor;
    more.classList.toggle("hidden", !state.searchCursor);
    $("#search-status").textContent = results.children.length
      ? `Results for "${term}"`
      : `No messages found for "${term}".`;
  } catch (error) {
    if (generation === state.searchGeneration && roomId === state.roomId) {
      $("#search-status").textContent = error.message;
    }
  } finally {
    if (generation === state.searchGeneration) more.disabled = false;
  }
}

$("#search-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const term = $("#search-input").value.trim();
  if (!state.roomId || !term) {
    $("#search-input").setCustomValidity("Enter text to search.");
    $("#search-input").reportValidity();
    return;
  }
  state.searchGeneration += 1;
  state.searchTerm = term;
  state.searchCursor = null;
  for (const article of $("#search-messages").children) readObserver.unobserve(article);
  $("#search-messages").replaceChildren();
  $("#search-status").textContent = "Searching...";
  $("#search-results").classList.remove("hidden");
  $("#more-search").classList.add("hidden");
  await loadSearchResults();
});
$("#search-input").addEventListener("input", (event) => event.target.setCustomValidity(""));
$("#more-search").addEventListener("click", () => loadSearchResults({ append: true }));
$("#close-search").addEventListener("click", () => {
  resetRoomSearch();
  if (state.roomId) {
    $("#search-input").disabled = false;
    $("#search-form button").disabled = false;
  }
});

$("#load-older-messages").addEventListener("click", async () => {
  if (!state.roomId || !state.messageCursor || state.loadingOlder) return;
  state.loadingOlder = true;
  const button = $("#load-older-messages");
  button.disabled = true;
  const roomId = state.roomId;
  try {
    const data = await request(
      `/api/rooms/${roomId}/messages?before=${encodeURIComponent(state.messageCursor)}`
    );
    if (roomId !== state.roomId) return;
    data.messages.forEach(renderMessage);
    state.messageCursor = data.nextCursor;
    button.classList.toggle("hidden", !state.messageCursor);
  } catch (error) {
    window.alert(error.message);
  } finally {
    state.loadingOlder = false;
    button.disabled = false;
  }
});

function connectSocket() {
  state.socket = io();
  state.socket.on("message:new", (message) => {
    if (message.roomId !== state.roomId) return;
    renderMessage(message, { prepend: true });
    const room = state.rooms.find((candidate) => candidate.id === message.roomId);
    if (room) {
      room.latestActivity = message.createdAt;
      state.rooms.sort((left, right) => {
        if (left.name === "Sala") return -1;
        if (right.name === "Sala") return 1;
        return new Date(right.latestActivity ?? right.createdAt) - new Date(left.latestActivity ?? left.createdAt);
      });
      renderRooms();
    }
  });
  state.socket.on("message:read", ({ roomId, messageIds, reader }) => {
    if (roomId === state.roomId) applyReadReceipt(messageIds, reader);
  });
  state.socket.on("pins:changed", ({ roomId }) => {
    if (roomId === state.roomId) loadPins();
  });
  state.socket.on("connect_error", () => {
    $("#status").textContent = "Realtime connection unavailable";
  });
  state.socket.on("connect", () => {
    $("#status").textContent = `${state.user.displayName} · ${state.user.familyName ?? "No family"} · Connected`;
    if (state.roomId) state.socket.emit("room:join", state.roomId);
  });
  state.socket.on("room:deleted", async () => {
    resetReads();
    resetPins();
    resetRoomSearch();
    state.roomId = null;
    await loadRooms();
  });
  state.socket.on("account:changed", () => {
    location.reload();
  });
}

async function enterApp(user) {
  state.socket?.disconnect();
  resetReads();
  resetPins();
  resetRoomSearch();
  state.user = user;
  if (user.isFamilyCode) {
    applyTheme("green");
    $("#theme-status").textContent = "";
  } else {
    try {
      const { theme } = await request("/api/profile/theme");
      applyTheme(theme);
      $("#theme-status").textContent = "";
    } catch (error) {
      applyTheme("green");
      $("#theme-status").textContent = `Unable to load saved theme: ${error.message}`;
    }
  }
  $("#registration-url").value = "";
  $("#registration-url-label").classList.add("hidden");
  $("#registration-link-message").textContent = "";
  state.roomId = null;
  state.rooms = [];
  $("#messages").replaceChildren();
  $("#room-title").textContent = "Choose a room";
  $("#room-note").textContent = "Create or select a room to begin.";
  $("#message-input").disabled = true;
  $("#message-form button").disabled = true;
  $("#load-older-messages").classList.add("hidden");
  $("#header-family").textContent = user.familyName ? `· ${user.familyName}` : "";
  showView("chat-view");
  $("#admin-button").classList.toggle("hidden", !user.isAdmin || user.isFamilyCode);
  $("#room-form").classList.toggle("hidden", Boolean(user.isFamilyCode));
  $("#profile-form").classList.toggle("hidden", Boolean(user.isFamilyCode));
  $("#status").textContent = `${user.displayName} · ${user.familyName ?? "No family"}${user.isFamilyCode ? " · Temporary access" : ""}`;
  $("#profile-avatar").classList.toggle("hidden", !user.avatarUrl);
  if (user.avatarUrl) $("#profile-avatar").src = user.avatarUrl;
  const { families } = await request("/api/families");
  const familySwitch = $("#family-switch");
  familySwitch.disabled = true;
  familySwitch.replaceChildren();
  for (const family of families) {
    const option = document.createElement("option");
    option.value = family.id;
    option.textContent = family.name;
    option.selected = family.id === user.familyId;
    familySwitch.append(option);
  }
  $("#family-switch-label").classList.toggle("hidden", families.length < 2 || Boolean(user.isFamilyCode));
  try {
    connectSocket();
    const requestedRoom = new URLSearchParams(location.search).get("room");
    await loadRooms();
    if (requestedRoom) {
      const room = state.rooms.find((candidate) => candidate.id === requestedRoom);
      if (room) await joinRoom(room);
    }
  } finally {
    familySwitch.disabled = false;
  }
}

$("#family-switch").addEventListener("change", async (event) => {
  event.target.disabled = true;
  try {
    const data = await request("/api/session/family", {
      method: "POST", body: JSON.stringify({ familyId: event.target.value })
    });
    await enterApp(data.user);
  } catch (error) {
    window.alert(error.message);
    location.reload();
  } finally {
    event.target.disabled = false;
  }
});

async function checkInvitation() {
  const params = new URLSearchParams(location.search);
  const resetToken = params.get("reset");
  const verifyToken = params.get("verify");
  const token = params.get("invite");
  if (!token && !resetToken && !verifyToken) return false;
  if (verifyToken) {
    try {
      const registration = await request(`/api/family-registration-verifications/${encodeURIComponent(verifyToken)}`);
      state.verifyToken = verifyToken;
      $("#auth-title").textContent = "Verify email and register";
      $("#auth-subtitle").textContent = `Join ${registration.familyName} as ${registration.displayName} (${registration.email}).`;
      $("#email").parentElement.classList.add("hidden");
      $("#email").required = false;
      $("#password").autocomplete = "new-password";
      $("#password").minLength = 12;
      $("#password").maxLength = 128;
      $("#password-label").firstChild.textContent = "New password (12+ characters) ";
      $("#auth-submit").textContent = "Verify and register";
      $("#forgot-password").classList.add("hidden");
      $("#family-code-login").classList.add("hidden");
      $("#back-to-login").classList.remove("hidden");
    } catch (error) {
      $("#auth-error").textContent = error.message;
    }
    return true;
  }
  if (resetToken) {
    try {
      const reset = await request(`/api/password-resets/${encodeURIComponent(resetToken)}`);
      state.resetToken = resetToken;
      $("#auth-title").textContent = "Choose a new password";
      $("#auth-subtitle").textContent = `Resetting the password for ${reset.email}`;
      $("#email").parentElement.classList.add("hidden");
      $("#email").required = false;
      $("#password").autocomplete = "new-password";
      $("#password").minLength = 12;
      $("#password").maxLength = 128;
      $("#password-label").firstChild.textContent = "New password (12+ characters) ";
      $("#auth-submit").textContent = "Reset password";
      $("#forgot-password").classList.add("hidden");
      $("#back-to-login").classList.remove("hidden");
      return true;
    } catch (error) {
      $("#auth-error").textContent = error.message;
      return true;
    }
  }
  try {
    const invitation = await request(`/api/invitations/${encodeURIComponent(token)}`);
    state.inviteToken = token;
    $("#auth-title").textContent = `Set up your account`;
    $("#auth-subtitle").textContent = `Invited as ${invitation.displayName} (${invitation.email})`;
    $("#email").parentElement.classList.add("hidden");
    $("#email").required = false;
    $("#password").autocomplete = "new-password";
    $("#password").minLength = 12;
    $("#password").maxLength = 128;
    $("#password-label").firstChild.textContent = "New password (12+ characters) ";
    $("#auth-submit").textContent = "Activate account";
    $("#forgot-password").classList.add("hidden");
    $("#back-to-login").classList.remove("hidden");
    $("#auth-error").textContent = "";
    return true;
  } catch (error) {
    $("#auth-error").textContent = error.message;
    return true;
  }
}

$("#auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#auth-submit");
  button.disabled = true;
  try {
    if (state.forgotMode) {
      const data = await request("/api/password-resets", {
        method: "POST", body: JSON.stringify({ email: $("#email").value })
      });
      $("#auth-error").classList.remove("error");
      $("#auth-error").classList.add("notice");
      $("#auth-error").textContent = data.message;
      return;
    }
    if (state.familyCodeMode) {
      const data = await request("/api/family-code/login", {
        method: "POST",
        body: JSON.stringify({
          familyName: $("#family-code-family").value,
          code: $("#family-code").value,
          guestName: $("#guest-name").value
        })
      });
      await enterApp(data.user);
      return;
    }
    if (state.resetToken) {
      await request(`/api/password-resets/${encodeURIComponent(state.resetToken)}`, {
        method: "POST", body: JSON.stringify({ password: $("#password").value })
      });
      history.replaceState(null, "", "/");
      resetLoginForm();
      $("#auth-error").classList.remove("error");
      $("#auth-error").classList.add("notice");
      $("#auth-error").textContent = "Password reset successfully. Sign in with your new password.";
      return;
    }
    if (state.verifyToken) {
      await request(`/api/family-registration-verifications/${encodeURIComponent(state.verifyToken)}`, {
        method: "POST", body: JSON.stringify({ password: $("#password").value })
      });
      history.replaceState(null, "", "/");
      resetLoginForm();
      $("#auth-error").classList.remove("error");
      $("#auth-error").classList.add("notice");
      $("#auth-error").textContent = "Email verified. You can now sign in.";
      return;
    }
    if (state.inviteToken) {
      const data = await request(`/api/invitations/${encodeURIComponent(state.inviteToken)}`, {
        method: "POST", body: JSON.stringify({ password: $("#password").value })
      });
      history.replaceState(null, "", "/");
      await enterApp(data.user);
      return;
    }
    const data = await request("/api/login", {
      method: "POST",
      body: JSON.stringify({ email: $("#email").value, password: $("#password").value })
    });
    await enterApp(data.user);
  } catch (error) {
    $("#auth-error").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

function resetLoginForm() {
  state.resetToken = null;
  state.inviteToken = null;
  state.verifyToken = null;
  state.forgotMode = false;
  state.familyCodeMode = false;
  $("#auth-title").textContent = "Welcome back";
  $("#auth-subtitle").textContent = "Sign in to join the conversation.";
  $("#email").parentElement.classList.remove("hidden");
  $("#email").required = true;
  $("#password").parentElement.classList.remove("hidden");
  $("#password").required = true;
  $("#password").autocomplete = "current-password";
  $("#password").removeAttribute("minlength");
  $("#password").removeAttribute("maxlength");
  $("#password").value = "";
  $("#email").value = "";
  $("#family-code-label").classList.add("hidden");
  $("#family-name-label").classList.add("hidden");
  $("#family-code-family").required = false;
  $("#family-code-family").value = "";
  $("#family-code").required = false;
  $("#family-code").value = "";
  $("#guest-name-label").classList.add("hidden");
  $("#guest-name").required = false;
  $("#guest-name").value = "";
  $("#password-label").firstChild.textContent = "Password ";
  $("#auth-submit").textContent = "Sign in";
  $("#forgot-password").classList.remove("hidden");
  $("#family-code-login").classList.remove("hidden");
  $("#back-to-login").classList.add("hidden");
  $("#auth-error").classList.remove("notice");
  $("#auth-error").classList.add("error");
  $("#auth-error").textContent = "";
}

$("#forgot-password").addEventListener("click", () => {
  state.forgotMode = true;
  $("#auth-title").textContent = "Reset your password";
  $("#auth-subtitle").textContent = "Enter your account email and we will send a reset link.";
  $("#password").parentElement.classList.add("hidden");
  $("#password").required = false;
  $("#auth-submit").textContent = "Send reset link";
  $("#forgot-password").classList.add("hidden");
  $("#family-code-login").classList.add("hidden");
  $("#back-to-login").classList.remove("hidden");
  $("#email").focus();
});

$("#family-code-login").addEventListener("click", async () => {
  state.familyCodeMode = true;
  $("#auth-title").textContent = "Family sign-in";
  $("#auth-subtitle").textContent = "Use the family code and a temporary name to access Sala. Your messages will be marked unregistered.";
  $("#email").parentElement.classList.add("hidden");
  $("#email").required = false;
  $("#password").parentElement.classList.add("hidden");
  $("#password").required = false;
  $("#family-name-label").classList.remove("hidden");
  $("#family-code-family").required = true;
  $("#family-code-label").classList.remove("hidden");
  $("#family-code").required = true;
  $("#guest-name-label").classList.remove("hidden");
  $("#guest-name").required = true;
  $("#auth-submit").textContent = "Enter temporarily";
  $("#forgot-password").classList.add("hidden");
  $("#family-code-login").classList.add("hidden");
  $("#back-to-login").classList.remove("hidden");
  $("#family-code-family").focus();
});

$("#back-to-login").addEventListener("click", () => {
  history.replaceState(null, "", "/");
  resetLoginForm();
});

function showJoinAccount(user) {
  $("#join-current").classList.toggle("hidden", !user);
  $("#join-options").classList.toggle("hidden", Boolean(user));
  if (user) {
    $("#join-current-user").textContent = user.isFamilyCode
      ? "Temporary sessions cannot join a family. Sign in with a registered account or create one."
      : `Signed in as ${user.displayName} (${user.email}).`;
    $("#join-current-button").classList.toggle("hidden", Boolean(user.isFamilyCode));
  }
}

async function checkRegistrationLink() {
  const token = new URLSearchParams(location.search).get("join");
  if (!token) return false;
  try {
    const link = await request(`/api/family-registration/${encodeURIComponent(token)}`);
    const session = await request("/api/session");
    state.registrationToken = token;
    $("#join-description").textContent = `Join ${link.familyName}. This link expires ${formatTime(link.expiresAt)} and may reach its usage limit sooner.`;
    showJoinAccount(session.user);
    showView("join-view");
  } catch (error) {
    $("#auth-error").textContent = error.message;
    showView("auth-view");
  }
  return true;
}

async function joinFamily() {
  const joined = await request(`/api/family-registration/${encodeURIComponent(state.registrationToken)}/join`, { method: "POST" });
  const session = await request("/api/session/family", {
    method: "POST", body: JSON.stringify({ familyId: joined.familyId })
  });
  history.replaceState(null, "", "/");
  state.registrationToken = null;
  await enterApp(session.user);
}

$("#join-current-button").addEventListener("click", async (event) => {
  event.target.disabled = true;
  try {
    await joinFamily();
  } catch (error) {
    $("#join-message").textContent = error.message;
  } finally {
    event.target.disabled = false;
  }
});

$("#join-signout").addEventListener("click", async () => {
  try {
    await request("/api/logout", { method: "POST" });
    showJoinAccount(null);
    $("#join-message").textContent = "";
  } catch (error) {
    $("#join-message").textContent = error.message;
  }
});

$("#join-signin-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  button.disabled = true;
  try {
    const session = await request("/api/login", {
      method: "POST",
      body: JSON.stringify({ email: $("#join-signin-email").value, password: $("#join-signin-password").value })
    });
    $("#join-signin-password").value = "";
    showJoinAccount(session.user);
    await joinFamily();
  } catch (error) {
    $("#join-message").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("#join-register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  button.disabled = true;
  try {
    const result = await request(`/api/family-registration/${encodeURIComponent(state.registrationToken)}/verify-email`, {
      method: "POST",
      body: JSON.stringify({ displayName: $("#join-name").value, email: $("#join-email").value })
    });
    $("#join-message").textContent = result.message;
  } catch (error) {
    $("#join-message").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("#logout").addEventListener("click", async () => {
  await request("/api/logout", { method: "POST" });
  state.socket?.disconnect();
  state.user = null;
  applyTheme("green");
  state.roomId = null;
  resetReads();
  resetPins();
  resetRoomSearch();
  $("#header-family").textContent = "";
  $("#status").textContent = "Private family chat";
  showView("auth-view");
});

$("#room-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await request("/api/rooms", {
      method: "POST", body: JSON.stringify({ name: $("#room-name").value })
    });
    $("#room-name").value = "";
    await loadRooms();
  } catch (error) {
    window.alert(error.message);
  }
});

$("#message-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = $("#message-input").value;
  const file = $("#message-image").files[0];
  if (!body.trim() && !file) return window.alert("Write a message or attach an image.");
  let imageUrl = null;
  const button = $("#message-form button");
  button.disabled = true;
  try {
    if (file) {
      const uploaded = await uploadImage(`/api/rooms/${state.roomId}/uploads`, file);
      imageUrl = uploaded.url;
    }
    state.socket.timeout(8000).emit(
      "message:send",
      { roomId: state.roomId, body, imageUrl },
      (error, result) => {
        button.disabled = false;
        if (error) return window.alert("Message timed out. Please try again.");
        if (result?.error) return window.alert(result.error);
        $("#message-input").value = "";
        $("#message-image").value = "";
      }
    );
  } catch (error) {
    button.disabled = false;
    window.alert(error.message);
  }
});

$("#profile-picture").addEventListener("change", async () => {
  const file = $("#profile-picture").files[0];
  if (!file) return;
  $("#profile-message").textContent = "Uploading...";
  try {
    const data = await uploadImage("/api/profile/avatar", file);
    state.user.avatarUrl = data.avatarUrl;
    $("#profile-avatar").src = data.avatarUrl;
    $("#profile-avatar").classList.remove("hidden");
    $("#profile-message").textContent = "Profile picture updated.";
  } catch (error) {
    $("#profile-message").textContent = error.message;
  } finally {
    $("#profile-picture").value = "";
  }
});

$("#theme-select").addEventListener("change", async (event) => {
  const select = event.target;
  const previousTheme = document.documentElement.dataset.theme || "green";
  select.disabled = true;
  $("#theme-status").textContent = "Saving theme...";
  try {
    const { theme } = await request("/api/profile/theme", {
      method: "PUT",
      body: JSON.stringify({ theme: select.value })
    });
    applyTheme(theme);
    $("#theme-status").textContent = "Theme saved to your account.";
  } catch (error) {
    select.value = previousTheme;
    $("#theme-status").textContent = `Unable to save theme: ${error.message}`;
  } finally {
    select.disabled = false;
  }
});

async function loadAdmin() {
  const currentUser = state.user;
  const [familyData, userData, roomData, auditData, deviceStatusData] = await Promise.all([
    request("/api/admin/families"), request("/api/admin/users"), request("/api/admin/rooms"),
    request("/api/admin/audit-logs"), request("/api/admin/device-status")
  ]);
  if (state.user !== currentUser) return;
  state.families = familyData.families;
  $("#family-section").classList.remove("hidden");
  $("#family-form").classList.toggle("hidden", !state.user.isSuperAdmin);
  const families = $("#families");
  families.replaceChildren();
  for (const family of familyData.families) {
    const item = document.createElement("div");
    item.className = "data-item";
    const name = document.createElement("strong");
    name.textContent = `${family.name} · ${family.codeConfigured ? "Code set" : "Code not set"}`;
    const actions = document.createElement("div");
    actions.className = "family-code-actions";
    const code = document.createElement("input");
    code.type = "password";
    code.minLength = 12;
    code.maxLength = 256;
    code.placeholder = "New family code (12+ characters)";
    code.setAttribute("aria-label", `New code for ${family.name}`);
    const save = document.createElement("button");
    save.type = "button";
    save.textContent = "Update code";
    save.addEventListener("click", async () => {
      if (code.value.length < 12) return window.alert("Family code must contain at least 12 characters.");
      try {
        await request(`/api/admin/families/${family.id}/code`, {
          method: "PATCH", body: JSON.stringify({ code: code.value })
        });
        code.value = "";
        await loadAdmin();
      } catch (error) {
        window.alert(error.message);
      }
    });
    actions.append(code, save);
    if (state.user.isSuperAdmin) {
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "room-delete";
      remove.textContent = "Delete family";
      remove.addEventListener("click", async () => {
        remove.disabled = true;
        try {
          const preview = await request(`/api/admin/families/${family.id}/deletion-preview`);
          if (preview.accounts.some((account) => account.isSuperAdmin)) {
            window.alert("Add every platform administrator to another family before deleting their last family.");
            return;
          }
          const accounts = preview.accounts.length
            ? preview.accounts.map((account) => `${account.displayName} (${account.email})`).join("\n")
            : "None";
          const confirmation = window.prompt(
            `Permanently delete "${preview.name}", its ${preview.rooms} room(s), ${preview.messages} message(s), and unused chat images?\n\n` +
            `Accounts with no other family will also be deleted:\n${accounts}\n\n` +
            `This cannot be undone. Memberships may change before deletion. Type the exact family name to confirm:`
          );
          if (confirmation === null) return;
          if (confirmation !== preview.name) {
            window.alert("Family name did not match; nothing was deleted.");
            return;
          }
          const result = await request(`/api/admin/families/${family.id}`, {
            method: "DELETE", body: JSON.stringify({ confirmName: confirmation, socketId: state.socket?.id })
          });
          if (result.cleanupPending === null || result.cleanupPending > 0) {
            window.alert("Family deleted, but some image files could not yet be removed. Cleanup will retry automatically.");
          }
          if (state.user.familyId === family.id) location.reload();
          else await loadAdmin();
        } catch (error) {
          window.alert(error.message);
        } finally {
          remove.disabled = false;
        }
      });
      actions.append(remove);
    }
    item.append(name, actions);
    families.append(item);
  }
  const inviteFamily = $("#invite-family");
  const registrationFamily = $("#registration-family");
  inviteFamily.replaceChildren();
  registrationFamily.replaceChildren();
  for (const family of familyData.families) {
    const option = document.createElement("option");
    option.value = family.id;
    option.textContent = family.name;
    if (family.id === state.user.familyId) option.selected = true;
    inviteFamily.append(option);
    registrationFamily.append(option.cloneNode(true));
  }
  inviteFamily.disabled = !state.user.isSuperAdmin && familyData.families.length === 1;
  registrationFamily.disabled = inviteFamily.disabled;
  if ([...registrationFamily.options].some((option) => option.value === state.user.familyId)) {
    registrationFamily.value = state.user.familyId;
  }

  const users = $("#users");
  users.replaceChildren();
  for (const user of userData.users) {
    const item = document.createElement("div");
    item.className = "data-item";
    const name = document.createElement("strong");
    name.textContent = `${user.displayName}${user.isSuperAdmin ? " (platform admin)" : ""}`;
    const detail = document.createElement("small");
    detail.textContent = `${user.email} · ${user.isActive ? "Active" : "Pending invitation"}`;
    item.append(name, detail);
    for (const membership of user.memberships) {
      const membershipRow = document.createElement("div");
      membershipRow.className = "membership-row";
      const role = document.createElement("label");
      role.className = "checkbox-label";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = membership.isAdmin;
      checkbox.disabled = user.isSuperAdmin;
      role.append(checkbox, `${membership.name} · Admin`);
      membershipRow.append(role);
      if (!user.isSuperAdmin) {
        const save = document.createElement("button");
        save.type = "button";
        save.textContent = "Save role";
        save.addEventListener("click", async () => {
          try {
            await request(`/api/admin/users/${user.id}`, {
              method: "PATCH",
              body: JSON.stringify({ familyId: membership.id, isAdmin: checkbox.checked })
            });
            await loadAdmin();
          } catch (error) {
            window.alert(error.message);
          }
        });
        membershipRow.append(save);
        if (state.user.isSuperAdmin && user.memberships.length > 1) {
          const remove = document.createElement("button");
          remove.type = "button";
          remove.className = "room-delete";
          remove.textContent = "Remove";
          remove.addEventListener("click", async () => {
            if (!window.confirm(`Remove ${user.displayName} from ${membership.name}?`)) return;
            try {
              await request(`/api/admin/users/${user.id}/families/${membership.id}`, { method: "DELETE" });
              await loadAdmin();
            } catch (error) {
              window.alert(error.message);
            }
          });
          membershipRow.append(remove);
        }
      }
      item.append(membershipRow);
    }
    if (state.user.isSuperAdmin) {
      const availableFamilies = familyData.families.filter(
        (family) => !user.memberships.some((membership) => membership.id === family.id)
      );
      if (availableFamilies.length === 0) {
        users.append(item);
        continue;
      }
      const actions = document.createElement("div");
      actions.className = "data-item-actions";
      const familySelect = document.createElement("select");
      familySelect.setAttribute("aria-label", `Add family for ${user.displayName}`);
      for (const family of availableFamilies) {
        const option = document.createElement("option");
        option.value = family.id;
        option.textContent = family.name;
        familySelect.append(option);
      }
      const role = document.createElement("label");
      role.className = "checkbox-label";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.disabled = user.isSuperAdmin;
      role.append(checkbox, " Admin");
      const save = document.createElement("button");
      save.type = "button";
      save.textContent = "Add family";
      save.addEventListener("click", async () => {
        try {
          await request(`/api/admin/users/${user.id}`, {
            method: "PATCH",
            body: JSON.stringify({ familyId: familySelect.value, isAdmin: checkbox.checked })
          });
          await loadAdmin();
        } catch (error) {
          window.alert(error.message);
        }
      });
      actions.append(familySelect, role, save);
      item.append(actions);
    }
    users.append(item);
  }
  const adminRooms = $("#admin-rooms");
  adminRooms.replaceChildren();
  for (const room of roomData.rooms) {
    const item = document.createElement("div");
    item.className = "data-item";
    const name = document.createElement("strong");
    name.textContent = room.name;
    const detail = document.createElement("small");
    detail.textContent = `${room.familyName} · Created by ${room.createdBy}`;
    item.append(name, detail);
    if (room.name !== "Sala") {
      const remove = document.createElement("button");
      remove.className = "room-delete";
      remove.textContent = "Delete";
      remove.addEventListener("click", async () => {
        if (!window.confirm(`Delete "${room.name}" and its full chat history?`)) return;
        try {
          await request(`/api/rooms/${room.id}`, { method: "DELETE" });
          await loadAdmin();
          await loadRooms();
        } catch (error) {
          window.alert(error.message);
        }
      });
      item.append(remove);
    }
    adminRooms.append(item);
  }
  const deviceStatuses = $("#admin-device-status");
  deviceStatuses.replaceChildren();
  for (const status of deviceStatusData.statuses) {
    const item = document.createElement("div");
    item.className = "data-item device-status-item";
    const summary = document.createElement("div");
    summary.className = "device-status-summary";
    if (status.avatarUrl) {
      const avatar = document.createElement("img");
      avatar.className = "avatar";
      avatar.src = status.avatarUrl;
      avatar.alt = `${status.displayName}'s profile picture`;
      summary.append(avatar);
    }
    const identity = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = status.deviceName
      ? `${status.displayName} · ${status.deviceName}`
      : status.displayName;
    const detail = document.createElement("small");
    detail.textContent = status.updatedAt
      ? `${status.deviceModel ?? status.platform ?? "Device"} · Battery ${status.batteryLevel ?? "unknown"}% · ${formatTime(status.updatedAt)}`
      : "No report yet";
    identity.append(name, detail);
    summary.append(identity);
    item.append(summary);
    if (status.latitude !== null && status.longitude !== null) {
      const location = document.createElement("a");
      location.className = "device-location";
      location.href = `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${status.latitude},${status.longitude}`)}`;
      location.target = "_blank";
      location.rel = "noopener noreferrer";
      location.textContent = `${Number(status.latitude).toFixed(5)}, ${Number(status.longitude).toFixed(5)}`;
      item.append(location);
    } else if (status.updatedAt) {
      const location = document.createElement("small");
      location.textContent = "Location unavailable";
      item.append(location);
    }
    const historyButton = document.createElement("button");
    historyButton.type = "button";
    historyButton.className = "secondary";
    historyButton.textContent = "View 3-day history";
    const history = document.createElement("div");
    history.className = "device-history hidden";
    historyButton.addEventListener("click", async () => {
      historyButton.disabled = true;
      try {
        if (!history.hidden && history.childElementCount > 0) {
          history.replaceChildren();
          history.classList.add("hidden");
          historyButton.textContent = "View 3-day history";
          return;
        }
        const data = await request(`/api/admin/device-status/${status.id}/history`);
        history.replaceChildren();
        if (!data.history.length) {
          history.textContent = "No reports in the last 3 days.";
        } else {
          for (const report of data.history) {
            const row = document.createElement("div");
            row.className = "device-history-row";
            const coordinates = report.latitude !== null && report.longitude !== null
              ? `${Number(report.latitude).toFixed(5)}, ${Number(report.longitude).toFixed(5)}`
              : "Location unavailable";
            const device = [report.deviceName, report.deviceModel, report.platform].filter(Boolean).join(" · ");
            row.textContent = `${formatTime(report.reportedAt)} · ${device || "Device"} · Battery ${report.batteryLevel ?? "unknown"}% · ${coordinates}`;
            history.append(row);
          }
        }
        history.classList.remove("hidden");
        historyButton.textContent = "Hide history";
      } catch (error) {
        window.alert(error.message);
      } finally {
        historyButton.disabled = false;
      }
    });
    item.append(historyButton, history);
    deviceStatuses.append(item);
  }
  const logs = $("#audit-logs");
  logs.replaceChildren();
  for (const log of auditData.logs) {
    const item = document.createElement("div");
    item.className = "data-item";
    const title = document.createElement("strong");
    title.textContent = `${log.action} · ${log.email ?? "Unknown user"}`;
    const detail = document.createElement("small");
    detail.textContent = `${log.ipAddress ?? "No IP"} · ${formatTime(log.createdAt)}`;
    item.append(title, detail);
    logs.append(item);
  }
}

$("#admin-button").addEventListener("click", async () => {
  showView("admin-view");
  await loadAdmin();
});
$("#close-admin").addEventListener("click", () => showView("chat-view"));

$("#family-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await request("/api/admin/families", {
      method: "POST",
      body: JSON.stringify({
        name: $("#family-name").value,
        code: $("#family-code-create").value
      })
    });
    $("#family-name").value = "";
    await loadAdmin();
  } catch (error) {
    window.alert(error.message);
  }
});

$("#invite-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#invite-message").textContent = "";
  try {
    await request("/api/admin/users", {
      method: "POST",
      body: JSON.stringify({
        displayName: $("#invite-name").value,
        email: $("#invite-email").value,
        familyId: $("#invite-family").value,
        isAdmin: $("#invite-admin").checked
      })
    });
    $("#invite-message").textContent = "Invitation sent.";
    event.target.reset();
    await loadAdmin();
  } catch (error) {
    $("#invite-message").textContent = error.message;
  }
});

$("#registration-link-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  button.disabled = true;
  $("#registration-link-message").textContent = "";
  $("#registration-url-label").classList.add("hidden");
  try {
    const result = await request("/api/admin/registration-links", {
      method: "POST",
      body: JSON.stringify({
        familyId: $("#registration-family").value,
        maxUses: Number($("#registration-limit").value)
      })
    });
    $("#registration-url").value = result.url;
    $("#registration-url-label").classList.remove("hidden");
    $("#registration-link-message").textContent = `Expires ${formatTime(result.expiresAt)}. Anyone with the link may join until the limit is reached.`;
  } catch (error) {
    $("#registration-link-message").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

(async () => {
  try {
    const data = await request("/api/version");
    $("#build-version").textContent = `Version ${data.version} · Commit ${data.commit ?? "unavailable"}`;
  } catch (error) {
    console.error("Unable to load build version:", error);
    $("#build-version").textContent = "Version unavailable";
  }
  if (await checkRegistrationLink() || await checkInvitation()) return;
  try {
    const data = await request("/api/session");
    if (data.user) await enterApp(data.user);
    else showView("auth-view");
  } catch {
    $("#auth-error").textContent = "Unable to reach the application.";
    showView("auth-view");
  }
})();
