
const dateFormat = new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeStyle: "short"});
const timeFormat = new Intl.DateTimeFormat("en-GB", {timeStyle: "medium"});
const cardWidth = 184;
const cardHeight = 78;
const maxZoom = 3;

function element(tag, value, className) {
  const part = document.createElement(tag);
  part.textContent = value;
  if (className) part.className = className;
  return part;
}
function when(value) {
  const time = new Date(value);
  return value && Number.isFinite(time.getTime()) ? dateFormat.format(time) : "Unknown";
}
function nameOf(device) {
  return device.display_name || device.label || device.name || device.mac_address || "Unknown device";
}
function category(device) {
  if (device.gateway) return ["router", "Router · Default gateway"];
  const types = {
    printer: ["printer", "Printer"],
    router: ["router", "Router"],
    laptop: ["computer", "Laptop"],
    smartphone: ["computer", "Smartphone"],
    server: ["computer", "Server"],
    iot: ["computer", "IoT device"],
  };
  return types[device.device_type] || ["computer", "Network device"];
}
function typeEvidence(device) {
  if (device.gateway) return "Default route of the Argowei server";
  if (device.type_source === "manual") return "Set manually in the inventory";
  if (device.device_type === "unknown" || !device.inferred) return "Insufficient evidence";
  const signals = {
    vendor: "Manufacturer",
    hostname: "Hostname",
    private_mac: "Private MAC",
    port: "Open port",
    mdns: "Service announcement",
  };
  const labels = new Set(device.inferred.evidence
    .filter(item => item.type === device.device_type)
    .map(item => signals[item.kind])
    .filter(Boolean));
  return [...labels, "Rule score " + device.inferred.confidence + "/100"].join(" · ");
}

function createGraph(nodes, byId, signal) {
  const stage = byId("stage");
  const world = byId("world");
  const canvas = byId("edges");
  const ctx = canvas.getContext("2d");
  const out = byId("zoom-out");
  const into = byId("zoom-in");
  const hub = {element: byId("observer"), x: 0, y: 0};
  let cards = [hub, ...nodes];
  const interactive = new Map(nodes.map(node => [node.element, node]));
  const colors = getComputedStyle(stage);
  const reachColor = colors.getPropertyValue("--snapshot").trim();
  const gatewayColor = colors.getPropertyValue("--gateway").trim();
  const sessionColor = colors.getPropertyValue("--live").trim();

  const camera = {x: 0, y: 0, scale: 1};
  const pointers = new Map();
  let selected = null;
  let compact = null;
  let width = 0;
  let height = 0;
  let minZoom = .35;
  let drag = null;
  let cancelClick = false;
  let frame = 0;

  function layout(compactMode) {
    compact = compactMode;
    if (compact) {
      hub.x = 0;
      for (const [index, node] of nodes.entries()) {
        node.x = 42;
        node.y = 107 + index * 92;
      }
    } else {
      const columns = Math.min(nodes.length, 4);
      hub.x = (columns - 1) * 106;
      for (const [index, node] of nodes.entries()) {
        node.x = (index % columns) * 212;
        node.y = 179 + Math.floor(index / columns) * 112;
      }
    }
    for (const {element: card, x, y} of cards) card.style.transform = "translate(" + x + "px, " + y + "px)";
  }

  function paint() {
    frame = 0;
    world.style.transform = "translate(" + camera.x + "px, " + camera.y + "px) scale(" + camera.scale + ")";
    stage.style.backgroundSize = 20 * camera.scale + "px " + 20 * camera.scale + "px";
    stage.style.backgroundPosition = camera.x + "px " + camera.y + "px";
    const scale = Math.min(window.devicePixelRatio || 1, 2);
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    ctx.clearRect(0, 0, width, height);
    ctx.translate(camera.x, camera.y);
    ctx.scale(camera.scale, camera.scale);
    for (const node of nodes) {
      const startX = hub.x + (compact ? 19 : cardWidth / 2);
      const startY = hub.y + cardHeight;
      const endX = node.x + (compact ? 0 : cardWidth / 2);
      const endY = node.y + (compact ? cardHeight / 2 : 0);
      function edge(color, offset, dash, highlight) {
        ctx.beginPath();
        ctx.moveTo(startX + offset, startY);
        if (compact) {
          ctx.lineTo(startX + offset, endY + offset);
          ctx.lineTo(endX, endY + offset);
        } else {
          const middle = (startY + endY) / 2;
          ctx.bezierCurveTo(startX + offset, middle, endX + offset, middle, endX + offset, endY);
        }
        ctx.strokeStyle = color;
        ctx.lineWidth = (highlight ? 2 : 1.4) / camera.scale;
        ctx.globalAlpha = highlight ? 1 : .72;
        ctx.setLineDash(dash);
        ctx.stroke();
      }
      edge(node.peer.gateway ? gatewayColor : reachColor, 0, [], node === selected);
      if (node.active) edge(sessionColor, 6 / camera.scale, [5 / camera.scale, 4 / camera.scale], true);
    }
    const percent = Math.round(camera.scale * 100) + "%";
    if (byId("zoom-level").value !== percent) byId("zoom-level").value = percent;
    out.disabled = camera.scale <= minZoom;
    into.disabled = camera.scale >= maxZoom;
  }
  function draw() {
    if (!frame) frame = requestAnimationFrame(paint);
  }
  function fit() {
    const left = Math.min(...cards.map(node => node.x));
    const top = Math.min(...cards.map(node => node.y));
    const right = Math.max(...cards.map(node => node.x)) + cardWidth;
    const bottom = Math.max(...cards.map(node => node.y)) + cardHeight;
    const margin = compact ? 15 : 30;
    const footer = 65;
    const fitScale = Math.min(1, (width - 2 * margin) / (right - left), (height - footer - margin) / (bottom - top));
    camera.scale = Math.max(.02, fitScale);
    minZoom = Math.min(.35, camera.scale);
    camera.x = (width - (left + right) * camera.scale) / 2;
    camera.y = (height - footer + margin - (top + bottom) * camera.scale) / 2;
    draw();
  }
  function resize() {
    const rect = stage.getBoundingClientRect();
    const previousWidth = width;
    const previousHeight = height;
    width = stage.clientWidth;
    height = stage.clientHeight;
    if (!width || !height) return;
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    const compactMode = rect.width < 570;
    // A hidden graph has no camera viewport. Fit its current nodes on return.
    if (compactMode !== compact || !previousWidth || !previousHeight) {
      layout(compactMode);
      fit();
      return;
    }
    camera.x += (width - previousWidth) / 2;
    camera.y += (height - previousHeight) / 2;
    draw();
  }
  function zoomTo(scale, x = width / 2, y = height / 2, nextX = x, nextY = y) {
    const next = Math.min(maxZoom, Math.max(minZoom, scale));
    const factor = next / camera.scale;
    camera.x = nextX - (x - camera.x) * factor;
    camera.y = nextY - (y - camera.y) * factor;
    camera.scale = next;
    draw();
  }
  function point(event) {
    const rect = stage.getBoundingClientRect();
    return {x: event.clientX - rect.left, y: event.clientY - rect.top - stage.clientTop};
  }
  function pinch() {
    const [a, b] = pointers.values();
    return {x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, span: Math.hypot(a.x - b.x, a.y - b.y)};
  }

  stage.addEventListener("wheel", event => {
    event.preventDefault();
    const {x, y} = point(event);
    const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? height : 1;
    const delta = Math.min(240, Math.max(-240, event.deltaY * unit));
    zoomTo(camera.scale * Math.exp(-delta * .002), x, y);
  }, {passive: false});
  stage.addEventListener("pointerdown", event => {
    if (event.pointerType === "touch" && !stage.hasAttribute("data-touch-controls")) return;
    if (event.button !== 0 || pointers.size >= 2) return;
    const position = point(event);
    pointers.set(event.pointerId, position);
    if (pointers.size === 2) {
      drag = null;
      cancelClick = true;
      stage.dataset.dragging = "";
      stage.setPointerCapture(event.pointerId);
      // A node may own implicit touch capture. Its events still bubble to the stage.
      return;
    }
    cancelClick = false;
    const button = event.target.closest("button.node");
    drag = {start: position, node: interactive.get(button), moved: false};
    if (!button) stage.setPointerCapture(event.pointerId);
  });
  stage.addEventListener("pointermove", event => {
    if (!pointers.has(event.pointerId)) return;
    const previous = pointers.get(event.pointerId);
    const priorPinch = pointers.size === 2 ? pinch() : null;
    const position = point(event);
    pointers.set(event.pointerId, position);
    if (priorPinch) {
      const current = pinch();
      const ratio = current.span / Math.max(1, priorPinch.span);
      zoomTo(camera.scale * ratio, priorPinch.x, priorPinch.y, current.x, current.y);
      return;
    }
    if (!drag) return;
    if (!drag.moved && Math.hypot(position.x - drag.start.x, position.y - drag.start.y) < 5) return;
    const reference = drag.moved ? previous : drag.start;
    const dx = position.x - reference.x;
    const dy = position.y - reference.y;
    if (!drag.moved) {
      drag.moved = true;
      cancelClick = true;
      stage.dataset.dragging = "";
      if (drag.node) stage.setPointerCapture(event.pointerId);
    }
    if (drag.node) {
      drag.node.x += dx / camera.scale;
      drag.node.y += dy / camera.scale;
      drag.node.element.style.transform = "translate(" + drag.node.x + "px, " + drag.node.y + "px)";
    } else {
      camera.x += dx;
      camera.y += dy;
    }
    draw();
  });
  function end(event) {
    if (!pointers.delete(event.pointerId)) return;
    if (pointers.size) {
      drag = {start: pointers.values().next().value, moved: true};
      return;
    }
    drag = null;
    delete stage.dataset.dragging;
  }
  for (const type of ["pointerup", "pointercancel"]) stage.addEventListener(type, end);
  stage.addEventListener("lostpointercapture", event => {
    // Implicit capture can transfer from a node to the stage when a drag starts.
    if (!stage.hasPointerCapture(event.pointerId)) end(event);
  });
  stage.addEventListener("pointerleave", event => {
    if (!stage.hasPointerCapture(event.pointerId)) end(event);
  });
  stage.addEventListener("click", event => {
    if (event.detail && cancelClick) {
      event.stopPropagation();
      cancelClick = false;
    }
  }, true);
  stage.addEventListener("keydown", event => {
    if (event.target !== stage) return;
    switch (event.key) {
      case "+": case "=": zoomTo(camera.scale * 1.2); break;
      case "-": zoomTo(camera.scale / 1.2); break;
      case "0": fit(); break;
      case "ArrowLeft": camera.x += 36; draw(); break;
      case "ArrowRight": camera.x -= 36; draw(); break;
      case "ArrowUp": camera.y += 36; draw(); break;
      case "ArrowDown": camera.y -= 36; draw(); break;
      default: return;
    }
    event.preventDefault();
  });
  stage.addEventListener("focusin", event => {
    const node = interactive.get(event.target);
    if (!node || !node.element.matches(":focus-visible")) return;
    const left = camera.x + node.x * camera.scale;
    const top = camera.y + node.y * camera.scale;
    if (left < 8 || left + cardWidth * camera.scale > width - 8 ||
        top < 8 || top + cardHeight * camera.scale > height - 8) {
      camera.x = width / 2 - (node.x + cardWidth / 2) * camera.scale;
      camera.y = height / 2 - (node.y + cardHeight / 2) * camera.scale;
      draw();
    }
  });
  out.addEventListener("click", () => zoomTo(camera.scale / 1.2));
  into.addEventListener("click", () => zoomTo(camera.scale * 1.2));
  byId("fit-view").addEventListener("click", fit);
  const touchControls = byId("touch-controls");
  touchControls.addEventListener("click", () => {
    const active = stage.toggleAttribute("data-touch-controls");
    touchControls.setAttribute("aria-pressed", String(active));
    touchControls.textContent = active ? "Done panning" : "Pan & zoom";
  });
  const resizeObserver = new ResizeObserver(resize);
  resizeObserver.observe(stage);
  signal.addEventListener("abort", () => {
    resizeObserver.disconnect();
    cancelAnimationFrame(frame);
  }, {once: true});
  return {
    draw,
    select(node) { selected = node; draw(); },
    replaceNodes() {
      cards = [hub, ...nodes];
      interactive.clear();
      for (const node of nodes) interactive.set(node.element, node);
      pointers.clear();
      drag = null;
      delete stage.dataset.dragging;
      if (width && height) {
        layout(compact);
        fit();
      }
    },
  };
}

export function mount(root, signal, evidenceLabel, subscribe, selectDevice, visit = {}) {
  const byId = id => root.querySelector("#" + id);
  const scope = byId("scope");
  const search = byId("find-device");
  const peers = byId("peers");
  const narrow = matchMedia("(max-width: 1150px)");
  const nodes = [];
  let graph;
  let page = 0;
  let catalog = [];
  let snapshot = null;
  search.value = visit.search ?? "";
  let state = "loading";
  let membership = "";
  let inventoryReady = false;
  let staleInventory = false;

  function report(message) {
    byId("status").hidden = !message;
    byId("status").textContent = message;
  }

  function field(key, value, className) {
    const row = document.createElement("div");
    row.append(element("dt", key), element("dd", value, className));
    return row;
  }

  function select(node) {
    visit.deviceId = node.id;
    for (const entry of nodes) entry.element.setAttribute("aria-pressed", String(entry === node));
    const {peer: device, evidence} = node;
    const [icon, description] = category(device);
    const nameSource = device.label ? "Manual label" : {
      rdns: "Reverse DNS", mdns: "Multicast DNS", dhcp: "DHCP", netbios: "NetBIOS",
    }[device.name_source] || "MAC address";
    byId("device-name").textContent = nameOf(device);
    byId("detail-shortcut").textContent = "Details: " + nameOf(device);
    byId("device-category").textContent = description;
    byId("device-icon").className = "icon icon-" + icon;
    byId("device-fields").replaceChildren(
      field("Observed relationship", device.gateway ? "Default-route gateway on " + scope.value : "Recorded discovery on " + scope.value),
      field("Type evidence", typeEvidence(device)),
      field("Name source", nameSource),
      field("MAC address", device.mac_address || "Unknown", "address"),
      ...device.addresses.map(address => field(
        (address.ip_address.includes(":") ? "IPv6" : "IPv4") + " · " + address.source.toUpperCase(),
        address.ip_address, "address",
      )),
      field("Last discovery observation", when(evidence.lastSeen)),
    );
    selectDevice(device.id);
    const fields = byId("device-live");
    fields.hidden = state !== "live";
    if (state === "live") fields.replaceChildren(
      field("Neighbor cache", evidence.mappingChanged ? "Conflicting MAC observed" : evidence.states.join(", ") || "No matching entry"),
      field("Matching server TCP sessions", evidence.tcpSessions === null ? "Unavailable" : String(evidence.tcpSessions)),
    );
    graph.select(node);
  }

  function createNode(id) {
    const item = document.createElement("li");
    const button = element("button", "", "node");
    button.type = "button";
    const icon = element("i", "", "icon");
    icon.setAttribute("aria-hidden", "true");
    const copy = element("span", "", "node-copy");
    const label = element("strong", "");
    const address = element("span", "", "node-address");
    const badge = element("span", "", "node-live");
    copy.append(label, address, badge);
    button.append(icon, copy);
    item.append(button);
    peers.append(item);
    const node = {id, element: button, icon, label, address, badge, x: 0, y: 0, active: false};
    button.addEventListener("click", () => select(node));
    return node;
  }

  function render(followSelection = true) {
    const pageSize = narrow.matches ? 3 : 4;
    const interfaces = snapshot?.interfaces ?? [];
    const requested = scope.value || visit.interfaceName;
    const selectedInterface = interfaces.find(item => item.name === requested) ?? interfaces[0];
    byId("topology-filters").hidden = !selectedInterface;
    if (!selectedInterface) {
      selectDevice(null);
      byId("layout").hidden = true;
      report(state === "unconfigured" ? "Configure a discovery interface to build a topology."
        : state === "offline" ? "The observation feed is unavailable. Reconnecting…"
          : "Loading discovery observations…");
      return;
    }
    const names = interfaces.map(item => item.name);
    if (names.join("\n") !== [...scope.options].map(option => option.value).join("\n")) {
      scope.replaceChildren(...names.map(name => new Option(name, name)));
      scope.value = selectedInterface.name;
    }
    visit.interfaceName = selectedInterface.name;
    visit.search = search.value;
    const query = search.value.trim().toLocaleLowerCase();
    const matching = catalog.filter(device => {
      if (!selectedInterface.devices[device.id]) return false;
      const terms = [nameOf(device), device.mac_address, ...device.addresses.map(address => address.ip_address)];
      return terms.some(term => term?.toLocaleLowerCase().includes(query));
    }).sort((a, b) => nameOf(a).localeCompare(nameOf(b)) || a.id - b.id);

    // A device can change pages as labels, inventory or viewport width change.
    const oldSelection = visit.deviceId;
    if (followSelection && oldSelection != null) {
      const index = matching.findIndex(device => device.id === oldSelection);
      if (index >= 0) page = Math.floor(index / pageSize);
    }
    page = Math.min(page, Math.max(0, Math.ceil(matching.length / pageSize) - 1));
    const visible = matching.slice(page * pageSize, (page + 1) * pageSize);
    byId("topology-pages").hidden = matching.length <= pageSize;
    byId("previous-page").disabled = page === 0;
    byId("next-page").disabled = (page + 1) * pageSize >= matching.length;
    byId("layout").hidden = !visible.length;
    if (!visible.length) {
      if (inventoryReady) visit.deviceId = null;
      selectDevice(null);
      report(!inventoryReady ? "Waiting for the inventory…"
        : query ? "No devices match this search."
          : "Discovery has not recorded devices on this interface yet.");
      return;
    }
    report(staleInventory ? "Showing the last loaded inventory." : "");
    byId("interface").textContent = scope.value;
    byId("counts").textContent = matching.length > pageSize
      ? (page * pageSize + 1) + "–" + (page * pageSize + visible.length) + " of " + matching.length
      : matching.length + (matching.length === 1 ? " device" : " devices");

    graph ??= createGraph(nodes, byId, signal);
    const key = JSON.stringify([scope.value, ...visible.map(device => device.id)]);
    const changed = membership !== key;
    if (changed) {
      peers.replaceChildren();
      nodes.splice(0, nodes.length, ...visible.map(device => createNode(device.id)));
      membership = key;
    }
    for (const [index, node] of nodes.entries()) {
      const device = visible[index];
      const evidence = selectedInterface.devices[device.id];
      const live = state === "live";
      node.evidence = evidence;
      node.peer = {...device, gateway: live && evidence.gateway};
      node.active = live && Boolean(evidence.tcpSessions);
      node.icon.className = "icon icon-" + category(node.peer)[0];
      node.label.textContent = node.label.title = nameOf(device);
      node.address.textContent = device.addresses.find(address => address.protocol === "V4")?.ip_address
        ?? device.addresses[0]?.ip_address ?? device.mac_address;
      node.badge.dataset.active = String(node.active);
      node.badge.dataset.conflict = String(live && evidence.mappingChanged);
      node.badge.textContent = live && (evidence.mappingChanged || node.active) ? evidenceLabel(evidence)
        : node.peer.gateway ? "Default-route gateway"
          : live ? evidenceLabel(evidence) : "Recorded discovery";
    }
    if (changed) graph.replaceNodes();
    select(nodes.find(node => node.id === oldSelection) ?? nodes.find(node => node.peer.gateway) ?? nodes[0]);
  }

  narrow.addEventListener("change", () => render(), {signal});
  scope.addEventListener("change", () => { page = 0; render(false); });
  search.addEventListener("input", () => { page = 0; render(false); });
  byId("previous-page").addEventListener("click", () => { page--; render(false); });
  byId("next-page").addEventListener("click", () => { page++; render(false); });
  byId("detail-shortcut").addEventListener("click", event => {
    event.preventDefault();
    byId("detail-title").focus();
    byId("detail-title").scrollIntoView({block: "start"});
  });
  const control = subscribe((update, devices) => {
    state = update.state;
    snapshot = update.snapshot ?? snapshot;
    staleInventory = inventoryReady && !devices;
    if (devices) {
      catalog = devices;
      inventoryReady = true;
    }
    const labels = {
      live: "Live", offline: "Live unavailable", unconfigured: "Setup required", paused: "Paused", loading: "Connecting",
    };
    // Keep the live regions quiet when only the observation time changes.
    const status = byId("live-status");
    const nextState = update.notice ? "partial" : state;
    if (status.dataset.state !== nextState) {
      status.dataset.state = nextState;
      status.textContent = update.notice ? "Partial" : labels[state];
    }
    const notice = byId("observation-notice");
    if (notice && notice.textContent !== (update.notice ?? "")) notice.textContent = update.notice ?? "";
    const at = state === "live" ? snapshot?.checkedAt : null;
    byId("snapshot").dateTime = at ?? "";
    byId("snapshot").textContent = at ? "Checked at " + timeFormat.format(new Date(at)) : "";
    byId("toggle-live").textContent = state === "paused" ? "Resume live" : "Pause live";
    render();
  });
  byId("toggle-live").addEventListener("click", () => control.setPaused(state !== "paused"));
}
