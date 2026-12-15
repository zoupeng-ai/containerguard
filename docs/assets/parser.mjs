/**
 * ContainerGuard Multi-Format Parser (Dockerfile + Lightweight YAML Subset for K8s / Docker Compose)
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node & browser).
 */

export function detectFormat(content, fileName = '') {
  const name = String(fileName || '').toLowerCase();
  if (name.includes('dockerfile') || name.endsWith('.dockerfile')) {
    return 'dockerfile';
  }
  const trimmed = String(content || '').trim();
  if (/^\s*(?:#.*\n)*\s*(?:ARG\s+.*\n\s*)*FROM\s+\S+/im.test(trimmed) && !/^\s*apiVersion\s*:/im.test(trimmed) && !/^\s*services\s*:/im.test(trimmed)) {
    return 'dockerfile';
  }
  if (/^\s*apiVersion\s*:/im.test(trimmed) && /^\s*kind\s*:/im.test(trimmed)) {
    return 'k8s';
  }
  if (/^\s*services\s*:/im.test(trimmed) || name.includes('compose')) {
    return 'compose';
  }
  return 'dockerfile';
}

/**
 * Parse a Dockerfile with line continuations (`\`), comments, and multi-stage `FROM ... AS ...` tracking.
 */
export function parseDockerfile(content) {
  const rawLines = String(content || '').replace(/\r\n/g, '\n').split('\n');
  const instructions = [];

  let i = 0;
  while (i < rawLines.length) {
    const startLine = i + 1;
    let line = rawLines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      i += 1;
      continue;
    }

    let combined = trimmed;
    while (combined.endsWith('\\') && i + 1 < rawLines.length) {
      combined = combined.slice(0, -1).trimEnd();
      i += 1;
      const nextTrimmed = rawLines[i].trim();
      if (nextTrimmed.startsWith('#')) {
        // Comment inside continuation block: skip comment line, keep continuing if needed
        continue;
      }
      combined = `${combined} ${nextTrimmed}`.trim();
    }

    const match = combined.match(/^([A-Za-z]+)\s+([\s\S]*)$/);
    if (match) {
      const cmd = match[1].toUpperCase();
      const args = match[2].trim();
      instructions.push({
        cmd,
        args,
        line: startLine,
        raw: combined,
      });
    }
    i += 1;
  }

  // Group instructions into build stages
  const stages = [];
  const globalArgs = [];
  let currentStage = null;

  for (const inst of instructions) {
    if (inst.cmd === 'FROM') {
      // Strip optional flags like --platform=...
      const tokens = inst.args.split(/\s+/).filter(Boolean);
      const nonFlagTokens = tokens.filter((t) => !t.startsWith('--'));
      const image = nonFlagTokens[0] || '';
      let alias = null;
      const asIdx = nonFlagTokens.findIndex((t) => t.toUpperCase() === 'AS');
      if (asIdx !== -1 && nonFlagTokens[asIdx + 1]) {
        alias = nonFlagTokens[asIdx + 1];
      }
      currentStage = {
        index: stages.length,
        image,
        alias,
        line: inst.line,
        instructions: [inst],
      };
      stages.push(currentStage);
    } else if (!currentStage) {
      if (inst.cmd === 'ARG') {
        globalArgs.push(inst);
      }
    } else {
      currentStage.instructions.push(inst);
    }
  }

  return {
    format: 'dockerfile',
    globalArgs,
    stages,
    instructions,
  };
}

/**
 * Strip inline YAML comments outside single/double quotes.
 */
function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

/**
 * Parse a YAML scalar or inline flow collection (`[...]`, `{...}`).
 */
function parseYamlScalar(raw) {
  const s = String(raw ?? '').trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);

  if (
    (s.startsWith('"') && s.endsWith('"') && s.length >= 2) ||
    (s.startsWith("'") && s.endsWith("'") && s.length >= 2)
  ) {
    return s.slice(1, -1);
  }

  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowItems(inner).map((item) => parseYamlScalar(item));
  }

  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const part of splitFlowItems(inner)) {
      const idx = findKeyColon(part);
      if (idx !== -1) {
        const k = unquoteKey(part.slice(0, idx).trim());
        const v = parseYamlScalar(part.slice(idx + 1).trim());
        obj[k] = v;
      }
    }
    return obj;
  }

  return s;
}

function splitFlowItems(inner) {
  const items = [];
  let cur = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && inner[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth -= 1;
      else if (ch === ',' && depth === 0) {
        items.push(cur.trim());
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) items.push(cur.trim());
  return items;
}

function unquoteKey(k) {
  if (
    (k.startsWith('"') && k.endsWith('"') && k.length >= 2) ||
    (k.startsWith("'") && k.endsWith("'") && k.length >= 2)
  ) {
    return k.slice(1, -1);
  }
  return k;
}

function findKeyColon(str) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      if (i + 1 === str.length || /\s/.test(str[i + 1])) {
        return i;
      }
    }
  }
  return -1;
}

function parseSingleYamlBlock(entries) {
  let idx = 0;

  function parseNode(minIndent) {
    if (idx >= entries.length) return null;
    const first = entries[idx];
    if (first.indent < minIndent) return null;
    if (first.text === '-' || first.text.startsWith('- ')) {
      return parseSequence(first.indent);
    }
    return parseMapping(first.indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (idx < entries.length) {
      const cur = entries[idx];
      if (cur.indent < seqIndent) break;
      if (cur.indent > seqIndent) break;
      if (!(cur.text === '-' || cur.text.startsWith('- '))) break;

      const afterDash = cur.text.slice(1).trim();
      const itemLine = cur.line;
      idx += 1;

      if (!afterDash) {
        if (idx < entries.length && entries[idx].indent > seqIndent) {
          arr.push(parseNode(entries[idx].indent));
        } else {
          arr.push(null);
        }
        continue;
      }

      const colonIdx = findKeyColon(afterDash);
      if (colonIdx !== -1) {
        // Inline map item inside sequence: `- name: app`
        const obj = { __line: itemLine };
        const key = unquoteKey(afterDash.slice(0, colonIdx).trim());
        const valRaw = afterDash.slice(colonIdx + 1).trim();
        const childIndent = seqIndent + 2;

        if (valRaw === '' || valRaw === '|' || valRaw === '>') {
          if (idx < entries.length && entries[idx].indent > seqIndent) {
            obj[key] = parseNode(entries[idx].indent);
          } else {
            obj[key] = null;
          }
        } else {
          obj[key] = parseYamlScalar(valRaw);
        }

        // Read sibling keys aligned at >= childIndent
        while (idx < entries.length && entries[idx].indent >= childIndent) {
          const sib = entries[idx];
          if (sib.indent === seqIndent && (sib.text === '-' || sib.text.startsWith('- '))) {
            break;
          }
          const sibColon = findKeyColon(sib.text);
          if (sibColon === -1) {
            idx += 1;
            continue;
          }
          const sk = unquoteKey(sib.text.slice(0, sibColon).trim());
          const sv = sib.text.slice(sibColon + 1).trim();
          const skIndent = sib.indent;
          idx += 1;
          if (sv === '' || sv === '|' || sv === '>') {
            if (idx < entries.length && entries[idx].indent > skIndent) {
              obj[sk] = parseNode(entries[idx].indent);
            } else {
              obj[sk] = null;
            }
          } else {
            obj[sk] = parseYamlScalar(sv);
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(afterDash));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (idx < entries.length) {
      const cur = entries[idx];
      if (cur.indent < mapIndent) break;
      if (cur.indent > mapIndent) {
        idx += 1;
        continue;
      }
      if (cur.text === '-' || cur.text.startsWith('- ')) break;

      const colonIdx = findKeyColon(cur.text);
      if (colonIdx === -1) {
        idx += 1;
        continue;
      }
      const key = unquoteKey(cur.text.slice(0, colonIdx).trim());
      const valRaw = cur.text.slice(colonIdx + 1).trim();
      const keyLine = cur.line;
      if (obj.__line === undefined) obj.__line = keyLine;
      idx += 1;

      if (valRaw === '' || valRaw === '|' || valRaw === '>') {
        if (idx < entries.length && entries[idx].indent > mapIndent) {
          const child = parseNode(entries[idx].indent);
          obj[key] = child;
        } else if (
          idx < entries.length &&
          entries[idx].indent === mapIndent &&
          (entries[idx].text === '-' || entries[idx].text.startsWith('- '))
        ) {
          // Sequence indented at same column as parent key (common in K8s/Compose YAML!)
          obj[key] = parseSequence(mapIndent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = parseYamlScalar(valRaw);
      }
      if (!obj.__lines) obj.__lines = {};
      obj.__lines[key] = keyLine;
    }
    return obj;
  }

  return parseNode(0);
}

/**
 * Parse multi-document YAML text into an array of JS objects with `__line` & `__lines` metadata.
 */
export function parseYamlDocuments(content) {
  const rawLines = String(content || '').replace(/\r\n/g, '\n').split('\n');
  const docBlocks = [];
  let current = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const cleaned = stripYamlComment(rawLines[i]);
    const trimmed = cleaned.trim();
    if (!trimmed) continue;
    if (trimmed === '---') {
      if (current.length) {
        docBlocks.push(current);
        current = [];
      }
      continue;
    }
    if (trimmed === '...') {
      if (current.length) {
        docBlocks.push(current);
        current = [];
      }
      continue;
    }
    const indent = cleaned.length - cleaned.trimStart().length;
    current.push({ indent, text: trimmed, line: i + 1 });
  }
  if (current.length) {
    docBlocks.push(current);
  }

  return docBlocks
    .map((block) => parseSingleYamlBlock(block))
    .filter((doc) => doc && typeof doc === 'object');
}
