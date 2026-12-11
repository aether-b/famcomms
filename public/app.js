const $ = (selector) => document.querySelector(selector);
const state = {
  user: null, rooms: [], families: [], roomId: null, socket: null,
  inviteToken: null, resetToken: null, forgotMode: false, familyCodeMode: false,
  familyIdentities: [], messageCursor: null, loadingOlder: false,
  searchGeneration: 0, searchTerm: "", searchCursor: null
};

function showView(name) {
  for (const id of ["auth-view", "chat-view", "admin-view"]) {
    $(`#${id}`).classList.toggle("hidden", id !== name);
  }
  $("#logout").classList.toggle("hidden", name === "auth-view");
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
  return article;
}

function renderMessage(message, { prepend = false } = {}) {
  const article = createMessageElement(message);
  if (prepend) $("#messages").prepend(article);
  else $("#messages").append(article);
  if (!prepend) $("#messages").scrollTop = $("#messages").scrollHeight;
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
  resetRoomSearch();
  state.roomId = room.id;
  renderRooms();
  $("#room-title").textContent = room.name;
  $("#room-note").textContent = `Created by ${room.createdBy ?? "a member"}`;
  $("#messages").replaceChildren();
  state.messageCursor = null;
  const data = await request(`/api/rooms/${room.id}/messages`);
  if (state.roomId !== room.id) return;
  data.messages.forEach(renderMessage);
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
    if (!append) results.replaceChildren();
    for (const message of [...data.messages].reverse()) results.append(createMessageElement(message));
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
  const oldHeight = $("#messages").scrollHeight;
  try {
    const data = await request(
      `/api/rooms/${state.roomId}/messages?before=${encodeURIComponent(state.messageCursor)}`
    );
    for (const message of [...data.messages].reverse()) {
      renderMessage(message, { prepend: true });
    }
    state.messageCursor = data.nextCursor;
    button.classList.toggle("hidden", !state.messageCursor);
    $("#messages").scrollTop = $("#messages").scrollHeight - oldHeight;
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
    renderMessage(message);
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
  state.socket.on("connect_error", () => {
    $("#status").textContent = "Realtime connection unavailable";
  });
  state.socket.on("connect", () => {
    $("#status").textContent = `${state.user.displayName} · ${state.user.familyName ?? "No family"} · Connected`;
    if (state.roomId) state.socket.emit("room:join", state.roomId);
  });
  state.socket.on("room:deleted", async () => {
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
  resetRoomSearch();
  state.user = user;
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
  const token = params.get("invite");
  if (!token && !resetToken) return false;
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
      if (state.familyIdentities.length === 0) {
        const data = await request("/api/family-code/identities", {
          method: "POST",
          body: JSON.stringify({
            familyName: $("#family-code-family").value,
            code: $("#family-code").value
          })
        });
        state.familyIdentities = data.identities;
        if (state.familyIdentities.length === 0) {
          throw new Error("This family has no active members.");
        }
        const select = $("#family-identity");
        select.replaceChildren();
        for (const identity of state.familyIdentities) {
          const option = document.createElement("option");
          option.value = identity.id;
          option.textContent = identity.displayName;
          select.append(option);
        }
        $("#family-identity-label").classList.remove("hidden");
        $("#family-identity").required = true;
        $("#auth-subtitle").textContent = `Choose an identity from ${data.family.name}.`;
        $("#auth-submit").textContent = "Enter temporarily";
        return;
      }
      const data = await request("/api/family-code/login", {
        method: "POST",
        body: JSON.stringify({
          familyName: $("#family-code-family").value,
          code: $("#family-code").value,
          identityId: $("#family-identity").value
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
  state.forgotMode = false;
  state.familyCodeMode = false;
  state.familyIdentities = [];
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
  $("#family-identity-label").classList.add("hidden");
  $("#family-identity").required = false;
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
  $("#auth-subtitle").textContent = "Use the family code for temporary access to Sala.";
  $("#email").parentElement.classList.add("hidden");
  $("#email").required = false;
  $("#password").parentElement.classList.add("hidden");
  $("#password").required = false;
  $("#family-name-label").classList.remove("hidden");
  $("#family-code-family").required = true;
  $("#family-code-label").classList.remove("hidden");
  $("#family-code").required = true;
  $("#auth-submit").textContent = "Find identities";
  $("#forgot-password").classList.add("hidden");
  $("#family-code-login").classList.add("hidden");
  $("#back-to-login").classList.remove("hidden");
  $("#family-code-family").focus();
});

$("#back-to-login").addEventListener("click", () => {
  history.replaceState(null, "", "/");
  resetLoginForm();
});

$("#logout").addEventListener("click", async () => {
  await request("/api/logout", { method: "POST" });
  state.socket?.disconnect();
  state.user = null;
  state.roomId = null;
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

async function loadAdmin() {
  const currentUser = state.user;
  const [familyData, userData, roomData, auditData] = await Promise.all([
    request("/api/admin/families"), request("/api/admin/users"), request("/api/admin/rooms"),
    request("/api/admin/audit-logs")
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
    item.append(name, actions);
    families.append(item);
  }
  const inviteFamily = $("#invite-family");
  inviteFamily.replaceChildren();
  for (const family of familyData.families) {
    const option = document.createElement("option");
    option.value = family.id;
    option.textContent = family.name;
    if (family.id === state.user.familyId) option.selected = true;
    inviteFamily.append(option);
  }
  inviteFamily.disabled = !state.user.isSuperAdmin && familyData.families.length === 1;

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

(async () => {
  try {
    const data = await request("/api/version");
    $("#build-version").textContent = `Version ${data.version} · Commit ${data.commit ?? "unavailable"}`;
  } catch (error) {
    console.error("Unable to load build version:", error);
    $("#build-version").textContent = "Version unavailable";
  }
  if (await checkInvitation()) return;
  try {
    const data = await request("/api/session");
    if (data.user) await enterApp(data.user);
    else showView("auth-view");
  } catch {
    $("#auth-error").textContent = "Unable to reach the application.";
    showView("auth-view");
  }
})();
