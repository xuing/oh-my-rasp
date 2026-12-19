const COLOR_LITERAL = /#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\b|\b(?:rgba?|hsla?)\s*\(/i;
const PALETTE_UTILITY = /(?:^|[\s:"'`])(?:[a-z0-9-]+:)*(?:bg|text|border|ring|fill|stroke|from|via|to|decoration|outline|shadow|accent|caret|divide)-(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose|white|black)(?:-\d{2,3})?(?:\/[\d.[\]%]+)?(?=$|[\s:"'`])/;
const COLOR_PROPERTIES = new Set([
  "color",
  "background",
  "backgroundColor",
  "borderColor",
  "fill",
  "stroke",
  "stopColor",
  "strokeStyle",
  "fillStyle"
]);
const COLOR_ATTRIBUTES = new Set(["className", "style", "fill", "stroke", "stopColor", "color"]);
const SVG_COLOR_ATTRIBUTES = new Set(["fill", "stroke", "stopColor"]);
const SEMANTIC_TOKENS = "panel, obsidian, raised, hairline, ink, muted, faint, signal, on-signal, critical, high, medium, low, info";

function attributeName(node) {
  return node.name && node.name.type === "JSXIdentifier" ? node.name.name : "";
}

function ancestors(node) {
  const out = [];
  for (let current = node.parent; current; current = current.parent) out.push(current);
  return out;
}

function jsxAttributeOf(node) {
  return ancestors(node).find((ancestor) => ancestor.type === "JSXAttribute") ?? null;
}

function propertyOf(node) {
  return ancestors(node).find((ancestor) => ancestor.type === "Property") ?? null;
}

function propertyName(property) {
  if (!property || property.computed) return "";
  if (property.key.type === "Identifier") return property.key.name;
  if (property.key.type === "Literal") return String(property.key.value);
  return "";
}

function isSvgFragmentUrl(text) {
  return /^url\(\s*#[^)\s]+\s*\)$/i.test(text.trim());
}

function stringPayload(node) {
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateElement") return node.value.cooked ?? node.value.raw;
  return "";
}

function staticStrings(node, out = []) {
  if (!node) return out;
  if (node.type === "Literal" && typeof node.value === "string") out.push(node.value);
  else if (node.type === "TemplateLiteral") for (const quasi of node.quasis) out.push(quasi.value.cooked ?? quasi.value.raw);
  else if (node.type === "JSXExpressionContainer") staticStrings(node.expression, out);
  else if (/^(?:Conditional|Logical|Binary)Expression$/.test(node.type)) {
    if (node.type === "BinaryExpression" && node.operator !== "+") return out;
    if (node.left) staticStrings(node.left, out);
    if (node.right) staticStrings(node.right, out);
    if (node.consequent) staticStrings(node.consequent, out);
    if (node.alternate) staticStrings(node.alternate, out);
  }
  return out;
}

function classTokens(text) {
  return text.split(/\s+/).filter(Boolean);
}

function hasSolidSignalFill(text) {
  return classTokens(text).some((token) => token.split(":").pop() === "bg-signal");
}

function hasObsidianText(text) {
  return classTokens(text).some((token) => token.split(":").pop() === "text-obsidian");
}

function literalLike(node) {
  if (!node) return null;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0].value.cooked ?? node.quasis[0].value.raw;
  return null;
}

const hardcodedColors = {
  meta: {
    type: "problem",
    docs: { description: "enforce semantic console color tokens and CSS custom properties" },
    schema: [],
    messages: {
      rawColor: "Hard-coded color literal in styling; use a semantic token from src/styles.css or var(--color-*).",
      palette: "Fixed Tailwind palette utility '{{token}}'; use semantic tokens from src/styles.css ({{tokens}}).",
      onSignal: "Solid bg-signal fill must use text-on-signal, not text-obsidian.",
      svgColor: "SVG color attribute {{name}} must be none, currentColor, transparent, url(#...), or var(--color-*)."
    }
  },
  create(context) {
    function checkString(node) {
      const text = stringPayload(node);
      if (!text) return;

      const attribute = jsxAttributeOf(node);
      const property = propertyOf(node);
      const inColorAttribute = attribute && COLOR_ATTRIBUTES.has(attributeName(attribute));
      const inColorProperty = COLOR_PROPERTIES.has(propertyName(property));
      if ((inColorAttribute || inColorProperty) && COLOR_LITERAL.test(text) && !isSvgFragmentUrl(text)) {
        context.report({ node, messageId: "rawColor" });
      }

      const palette = new RegExp(PALETTE_UTILITY.source, "g");
      let match;
      while ((match = palette.exec(text))) {
        const utility = match[0].trim().replace(/^["'`]|["'`]$/g, "");
        context.report({
          node,
          messageId: "palette",
          data: { token: utility, tokens: SEMANTIC_TOKENS }
        });
      }
    }

    return {
      Literal: checkString,
      TemplateElement: checkString,
      JSXAttribute(node) {
        const name = attributeName(node);
        if (name === "className") {
          const text = staticStrings(node.value).join(" ");
          if (hasSolidSignalFill(text) && hasObsidianText(text)) {
            context.report({ node, messageId: "onSignal" });
          }
        }
        if (!SVG_COLOR_ATTRIBUTES.has(name) || !node.value) return;
        let value = null;
        if (node.value.type === "Literal") value = literalLike(node.value);
        else if (node.value.type === "JSXExpressionContainer") value = literalLike(node.value.expression);
        if (value === null) return;
        const trimmed = value.trim();
        const allowed = trimmed === "none" ||
          trimmed === "currentColor" ||
          trimmed === "transparent" ||
          /^url\(\s*#[^)\s]+\s*\)$/.test(trimmed) ||
          /^var\(--color-[A-Za-z0-9-]+\)$/.test(trimmed);
        if (!allowed) context.report({ node, messageId: "svgColor", data: { name } });
      }
    };
  }
};

const ALLOWED_TEXT_TOKENS = new Set([
  "OhMyRasp", "KEV", "CPU", "p50", "p95", "v1", "HTTP", "HTTPS", "JSON", "NDJSON", "RBAC", "JDK", "JVM",
  "TLS", "API", "URL", "URI", "SQL", "ID", "ms", "KB", "MB", "GB", "OK", "N/A", "CVE", "CSV", "SVG", "PNG", "UTC"
]);

function alphaTokens(text) {
  return text.match(/[A-Za-z][A-Za-z0-9]*(?:\/[A-Za-z0-9]+)?/g) ?? [];
}

function solelyAllowedTokens(text) {
  const tokens = alphaTokens(text);
  return tokens.length > 0 && tokens.every((token) => ALLOWED_TEXT_TOKENS.has(token));
}

function rawStringValue(node) {
  if (!node) return null;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "JSXExpressionContainer") {
    const expression = node.expression;
    if (expression.type === "Literal" && typeof expression.value === "string") return expression.value;
    if (expression.type === "TemplateLiteral" && expression.expressions.length === 0) {
      return expression.quasis[0].value.cooked ?? expression.quasis[0].value.raw;
    }
  }
  return null;
}

function isBrowserDialog(node) {
  if (node.type === "Identifier") return ["confirm", "prompt", "alert"].includes(node.name);
  return node.type === "MemberExpression" &&
    !node.computed &&
    node.object.type === "Identifier" &&
    node.object.name === "window" &&
    node.property.type === "Identifier" &&
    ["confirm", "prompt", "alert"].includes(node.property.name);
}

const untranslatedJsx = {
  meta: {
    type: "problem",
    docs: { description: "require user-facing JSX text and browser dialog copy to go through t()" },
    schema: [],
    messages: {
      jsxText: "User-facing JSX text must be translated with t(...): '{{text}}'.",
      attribute: "User-facing {{name}} text must be translated with t(...).",
      placeholder: "Multi-word English placeholder prose must be translated with t(...); technical examples may stay literal.",
      dialog: "Browser dialog copy must be translated with t(...)."
    }
  },
  create(context) {
    return {
      JSXText(node) {
        const text = node.value.replace(/\s+/g, " ").trim();
        if (!/[A-Za-z]{2,}/.test(text) || solelyAllowedTokens(text)) return;
        context.report({ node, messageId: "jsxText", data: { text } });
      },
      JSXAttribute(node) {
        const name = attributeName(node);
        const value = rawStringValue(node.value);
        if (["aria-label", "title", "alt"].includes(name) && value !== null) {
          if (/[A-Za-z]{2,}/.test(value) && !solelyAllowedTokens(value)) {
            context.report({ node, messageId: "attribute", data: { name } });
          }
        }
        if (name === "placeholder" && value !== null && /^[A-Z][a-z]+(?:\s+[A-Za-z]+)+/.test(value.trim())) {
          context.report({ node, messageId: "placeholder" });
        }
      },
      CallExpression(node) {
        if (!isBrowserDialog(node.callee) || node.arguments.length === 0) return;
        const first = node.arguments[0];
        if ((first.type === "Literal" && typeof first.value === "string") || first.type === "TemplateLiteral") {
          context.report({ node: first, messageId: "dialog" });
        }
      }
    };
  }
};

export default {
  rules: {
    "no-hardcoded-colors": hardcodedColors,
    "no-untranslated-jsx": untranslatedJsx
  }
};
