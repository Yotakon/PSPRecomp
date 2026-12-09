#include "psprecomp/common.hpp"
#include "psprecomp/decoder.hpp"
#include "psprecomp/codegen_policy.hpp"
#include "psprecomp/elf32.hpp"
#include "psprecomp/program_analysis.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <cmath>
#include <limits>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <map>
#include <regex>
#include <string_view>
#include <set>
#include <sstream>
#include <unordered_map>
#include <vector>

#if defined(__ANDROID__)
#include <malloc.h>
extern "C" int mallopt(int param, int value) __attribute__((weak));
#ifndef M_PURGE
#define M_PURGE (-101)
#endif
#ifndef M_PURGE_ALL
#define M_PURGE_ALL (-104)
#endif
#endif

namespace {
struct Function {
    std::string name;
    std::uint32_t address{};
    std::uint32_t size{};
};

std::uint32_t parse_hex(std::string text) {
    if (text.starts_with("0x") || text.starts_with("0X")) text.erase(0, 2);
    std::uint32_t value{};
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, 16);
    if (result.ec != std::errc{}) throw psprecomp::Error("Invalid hex value: " + text);
    return value;
}

std::vector<Function> load_functions(const std::filesystem::path &path) {
    std::ifstream in(path);
    if (!in) throw psprecomp::Error("Cannot open function CSV: " + path.string());
    std::vector<Function> out;
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(in, line)) {
        ++line_number;
        if (line.empty() || line[0] == '#' || line.starts_with("name,")) continue;
        std::stringstream stream(line);
        std::string name, address, size;
        if (!std::getline(stream, name, ',') || !std::getline(stream, address, ',') || !std::getline(stream, size)) {
            throw psprecomp::Error("Invalid function CSV line " + std::to_string(line_number));
        }
        out.push_back({name, parse_hex(address), parse_hex(size)});
    }
    return out;
}

std::string safe_name(const std::string &name, std::uint32_t address) {
    std::string out;
    for (char c : name) out += (std::isalnum(static_cast<unsigned char>(c)) || c == '_') ? c : '_';
    if (out.empty() || std::isdigit(static_cast<unsigned char>(out.front()))) {
        out = "fn_" + psprecomp::hex32(address).substr(2) + "_" + out;
    }
    return out;
}

std::string cpp_escape(const std::string &text) {
    std::string out;
    for (char c : text) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else out += c;
    }
    return out;
}

std::string reg(std::uint32_t index) {
    // Allegrex/MIPS $zero is immutable. Emitting a literal lets the host
    // compiler fold branches/arithmetic instead of materializing a load from
    // AllegrexContext for every source-register use of r0.
    if (index == 0u) return "0u";
    return "ctx.gpr[" + std::to_string(index) + "]";
}

std::string emit_regular(const psprecomp::DecodedInstruction &d, std::uint32_t pc) {
    const auto imm = static_cast<std::int32_t>(d.immediate);
    const auto uimm = static_cast<std::uint16_t>(d.immediate);
    std::ostringstream out;
    switch (d.kind) {
    case psprecomp::OpcodeKind::Nop: out << "    // nop\n"; break;
    case psprecomp::OpcodeKind::Break:
        out << "    // break: debug trap, a no-op when no debugger is attached\n";
        break;
    case psprecomp::OpcodeKind::Sync:
    case psprecomp::OpcodeKind::Cache:
        out << psprecomp::codegen::memory_ordering_statement(d.kind);
        break;
    case psprecomp::OpcodeKind::Addiu: out << "    ctx.set_gpr(" << d.rt << ", " << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "));\n"; break;
    case psprecomp::OpcodeKind::Slti: out << "    ctx.set_gpr(" << d.rt << ", static_cast<std::int32_t>(" << reg(d.rs) << ") < " << imm << " ? 1u : 0u);\n"; break;
    case psprecomp::OpcodeKind::Sltiu: out << "    ctx.set_gpr(" << d.rt << ", " << reg(d.rs) << " < static_cast<std::uint32_t>(" << imm << ") ? 1u : 0u);\n"; break;
    case psprecomp::OpcodeKind::Andi: out << "    ctx.set_gpr(" << d.rt << ", " << reg(d.rs) << " & " << uimm << "u);\n"; break;
    case psprecomp::OpcodeKind::Ori: out << "    ctx.set_gpr(" << d.rt << ", " << reg(d.rs) << " | " << uimm << "u);\n"; break;
    case psprecomp::OpcodeKind::Xori: out << "    ctx.set_gpr(" << d.rt << ", " << reg(d.rs) << " ^ " << uimm << "u);\n"; break;
    case psprecomp::OpcodeKind::Lui: out << "    ctx.set_gpr(" << d.rt << ", " << uimm << "u << 16u);\n"; break;
    case psprecomp::OpcodeKind::Add:
        out << "    { const bool signed_ok = ctx.execute_signed_add(" << d.rd << "u, " << d.rs << "u, " << d.rt
            << "u);\n"
            << "      if (!signed_ok) { rt.arithmetic_overflow(" << psprecomp::hex32(pc) << "u, "
            << psprecomp::hex32(d.word) << "u); return; } }\n";
        break;
    case psprecomp::OpcodeKind::Addu: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << " + " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Sub:
        out << "    { const bool signed_ok = ctx.execute_signed_sub(" << d.rd << "u, " << d.rs << "u, " << d.rt
            << "u);\n"
            << "      if (!signed_ok) { rt.arithmetic_overflow(" << psprecomp::hex32(pc) << "u, "
            << psprecomp::hex32(d.word) << "u); return; } }\n";
        break;
    case psprecomp::OpcodeKind::Subu: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << " - " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::And: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << " & " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Or: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << " | " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Xor: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << " ^ " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Nor: out << "    ctx.set_gpr(" << d.rd << ", ~(" << reg(d.rs) << " | " << reg(d.rt) << "));\n"; break;
    case psprecomp::OpcodeKind::Slt: out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::int32_t>(" << reg(d.rs) << ") < static_cast<std::int32_t>(" << reg(d.rt) << ") ? 1u : 0u);\n"; break;
    case psprecomp::OpcodeKind::Sltu: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << " < " << reg(d.rt) << " ? 1u : 0u);\n"; break;
    case psprecomp::OpcodeKind::Max: out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::int32_t>(" << reg(d.rs) << ") > static_cast<std::int32_t>(" << reg(d.rt) << ") ? " << reg(d.rs) << " : " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Min: out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::int32_t>(" << reg(d.rs) << ") < static_cast<std::int32_t>(" << reg(d.rt) << ") ? " << reg(d.rs) << " : " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Movz:
        out << "    if (" << reg(d.rt) << " == 0u) ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << ");\n";
        break;
    case psprecomp::OpcodeKind::Movn:
        out << "    if (" << reg(d.rt) << " != 0u) ctx.set_gpr(" << d.rd << ", " << reg(d.rs) << ");\n";
        break;
    case psprecomp::OpcodeKind::Sll: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rt) << " << " << d.sa << "u);\n"; break;
    case psprecomp::OpcodeKind::Srl: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rt) << " >> " << d.sa << "u);\n"; break;
    case psprecomp::OpcodeKind::Sra: out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::uint32_t>(static_cast<std::int32_t>(" << reg(d.rt) << ") >> " << d.sa << "u));\n"; break;
    case psprecomp::OpcodeKind::Rotr: out << "    ctx.set_gpr(" << d.rd << ", std::rotr(" << reg(d.rt) << ", " << d.sa << "));\n"; break;
    case psprecomp::OpcodeKind::Sllv: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rt) << " << (" << reg(d.rs) << " & 31u));\n"; break;
    case psprecomp::OpcodeKind::Srlv: out << "    ctx.set_gpr(" << d.rd << ", " << reg(d.rt) << " >> (" << reg(d.rs) << " & 31u));\n"; break;
    case psprecomp::OpcodeKind::Srav: out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::uint32_t>(static_cast<std::int32_t>(" << reg(d.rt) << ") >> (" << reg(d.rs) << " & 31u)));\n"; break;
    case psprecomp::OpcodeKind::Rotrv: out << "    ctx.set_gpr(" << d.rd << ", std::rotr(" << reg(d.rt) << ", static_cast<int>(" << reg(d.rs) << " & 31u)));\n"; break;
    case psprecomp::OpcodeKind::Clz:
        out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::uint32_t>(std::countl_zero(" << reg(d.rs) << ")));\n";
        break;
    case psprecomp::OpcodeKind::Clo:
        out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::uint32_t>(std::countl_one(" << reg(d.rs) << ")));\n";
        break;
    case psprecomp::OpcodeKind::Ext: {
        const std::uint32_t size = d.rd + 1u;
        const std::uint32_t mask = size == 32u ? 0xFFFFFFFFu : ((1u << size) - 1u);
        out << "    ctx.set_gpr(" << d.rt << ", (" << reg(d.rs) << " >> " << d.sa << "u) & " << psprecomp::hex32(mask) << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Ins: {
        const std::uint32_t size = d.rd >= d.sa ? d.rd - d.sa + 1u : 0u;
        const std::uint32_t source_mask = size == 32u ? 0xFFFFFFFFu : (size == 0u ? 0u : ((1u << size) - 1u));
        const std::uint32_t destination_mask = source_mask << d.sa;
        out << "    ctx.set_gpr(" << d.rt << ", (" << reg(d.rt) << " & ~" << psprecomp::hex32(destination_mask)
            << "u) | ((" << reg(d.rs) << " & " << psprecomp::hex32(source_mask) << "u) << " << d.sa << "u));\n";
        break;
    }
    case psprecomp::OpcodeKind::Seb:
        out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int8_t>(" << reg(d.rt) << "))));\n";
        break;
    case psprecomp::OpcodeKind::Seh:
        out << "    ctx.set_gpr(" << d.rd << ", static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>(" << reg(d.rt) << "))));\n";
        break;
    case psprecomp::OpcodeKind::Bitrev:
        out << "    ctx.set_gpr(" << d.rd << ", [](std::uint32_t value) { "
               "value = ((value >> 1u) & 0x55555555u) | ((value & 0x55555555u) << 1u); "
               "value = ((value >> 2u) & 0x33333333u) | ((value & 0x33333333u) << 2u); "
               "value = ((value >> 4u) & 0x0F0F0F0Fu) | ((value & 0x0F0F0F0Fu) << 4u); "
               "value = ((value >> 8u) & 0x00FF00FFu) | ((value & 0x00FF00FFu) << 8u); "
               "return (value >> 16u) | (value << 16u); }(" << reg(d.rt) << "));\n";
        break;
    case psprecomp::OpcodeKind::Wsbh:
        out << "    ctx.set_gpr(" << d.rd << ", ((" << reg(d.rt) << " & 0x00FF00FFu) << 8u) | ((" << reg(d.rt) << " & 0xFF00FF00u) >> 8u));\n";
        break;
    case psprecomp::OpcodeKind::Wsbw:
        out << "    ctx.set_gpr(" << d.rd << ", ((" << reg(d.rt) << " & 0x000000FFu) << 24u) | ((" << reg(d.rt) << " & 0x0000FF00u) << 8u) | ((" << reg(d.rt) << " & 0x00FF0000u) >> 8u) | ((" << reg(d.rt) << " & 0xFF000000u) >> 24u));\n";
        break;
    case psprecomp::OpcodeKind::Lw: out << "    ctx.set_gpr(" << d.rt << ", rt.memory().aot_load32(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << ")));\n"; break;
    case psprecomp::OpcodeKind::Lwl: out << "    ctx.set_gpr(" << d.rt << ", rt.memory().aot_load_word_left(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), " << reg(d.rt) << "));\n"; break;
    case psprecomp::OpcodeKind::Lwr: out << "    ctx.set_gpr(" << d.rt << ", rt.memory().aot_load_word_right(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), " << reg(d.rt) << "));\n"; break;
    case psprecomp::OpcodeKind::Sw: out << "    rt.memory().aot_store32(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Swl: out << "    rt.memory().aot_store_word_left(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Swr: out << "    rt.memory().aot_store_word_right(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), " << reg(d.rt) << ");\n"; break;
    case psprecomp::OpcodeKind::Lh: out << "    ctx.set_gpr(" << d.rt << ", static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>(rt.memory().aot_load16(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "))))));\n"; break;
    case psprecomp::OpcodeKind::Lhu: out << "    ctx.set_gpr(" << d.rt << ", rt.memory().aot_load16(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << ")));\n"; break;
    case psprecomp::OpcodeKind::Sh: out << "    rt.memory().aot_store16(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), static_cast<std::uint16_t>(" << reg(d.rt) << "));\n"; break;
    case psprecomp::OpcodeKind::Lb: out << "    ctx.set_gpr(" << d.rt << ", static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int8_t>(rt.memory().aot_load8(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "))))));\n"; break;
    case psprecomp::OpcodeKind::Lbu: out << "    ctx.set_gpr(" << d.rt << ", rt.memory().aot_load8(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << ")));\n"; break;
    case psprecomp::OpcodeKind::Sb: out << "    rt.memory().aot_store8(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), static_cast<std::uint8_t>(" << reg(d.rt) << "));\n"; break;
    case psprecomp::OpcodeKind::Lwc1: out << "    ctx.fpr[" << d.rt << "] = std::bit_cast<float>(rt.memory().aot_load32(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << ")));\n"; break;
    case psprecomp::OpcodeKind::Swc1: out << "    rt.memory().aot_store32(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << imm << "), std::bit_cast<std::uint32_t>(ctx.fpr[" << d.rt << "]));\n"; break;
    case psprecomp::OpcodeKind::Mfhi: out << "    ctx.set_gpr(" << d.rd << ", ctx.hi);\n"; break;
    case psprecomp::OpcodeKind::Mflo: out << "    ctx.set_gpr(" << d.rd << ", ctx.lo);\n"; break;
    case psprecomp::OpcodeKind::Mthi: out << "    ctx.hi = " << reg(d.rs) << ";\n"; break;
    case psprecomp::OpcodeKind::Mtlo: out << "    ctx.lo = " << reg(d.rs) << ";\n"; break;
    case psprecomp::OpcodeKind::Mult:
        out << "    { const std::int64_t product = static_cast<std::int64_t>(static_cast<std::int32_t>(" << reg(d.rs) << ")) * "
            << "static_cast<std::int64_t>(static_cast<std::int32_t>(" << reg(d.rt) << ")); "
            << "ctx.lo = static_cast<std::uint32_t>(product); ctx.hi = static_cast<std::uint32_t>(static_cast<std::uint64_t>(product) >> 32u); }\n";
        break;
    case psprecomp::OpcodeKind::Multu:
        out << "    { const std::uint64_t product = static_cast<std::uint64_t>(" << reg(d.rs) << ") * static_cast<std::uint64_t>(" << reg(d.rt) << "); "
            << "ctx.lo = static_cast<std::uint32_t>(product); ctx.hi = static_cast<std::uint32_t>(product >> 32u); }\n";
        break;
    case psprecomp::OpcodeKind::Div:
        // $zero is emitted as a literal 0u.  If it is also the divisor, do not
        // emit a syntactically present / or % expression at all: MSVC diagnoses
        // division by a compile-time zero even when it sits behind an ordinary
        // `if (divisor == 0)` guard.  This is also cheaper and exactly matches
        // Allegrex/MIPS divide-by-zero HI/LO semantics.
        if (d.rt == 0u) {
            out << "    { const std::int32_t dividend = static_cast<std::int32_t>(" << reg(d.rs) << "); "
                << "ctx.lo = dividend >= 0 ? 0xFFFFFFFFu : 1u; "
                << "ctx.hi = static_cast<std::uint32_t>(dividend); }\n";
        } else {
            out << "    { const std::int32_t dividend = static_cast<std::int32_t>(" << reg(d.rs) << "); "
                << "const std::int32_t divisor = static_cast<std::int32_t>(" << reg(d.rt) << "); "
                << "if (divisor == 0) { ctx.lo = dividend >= 0 ? 0xFFFFFFFFu : 1u; ctx.hi = static_cast<std::uint32_t>(dividend); } "
                << "else if (dividend == static_cast<std::int32_t>(0x80000000u) && divisor == -1) { ctx.lo = 0x80000000u; ctx.hi = 0u; } "
                << "else { ctx.lo = static_cast<std::uint32_t>(dividend / divisor); ctx.hi = static_cast<std::uint32_t>(dividend % divisor); } }\n";
        }
        break;
    case psprecomp::OpcodeKind::Divu:
        if (d.rt == 0u) {
            out << "    { const std::uint32_t dividend = " << reg(d.rs) << "; "
                << "ctx.lo = 0xFFFFFFFFu; ctx.hi = dividend; }\n";
        } else {
            out << "    { const std::uint32_t dividend = " << reg(d.rs) << "; const std::uint32_t divisor = " << reg(d.rt) << "; "
                << "if (divisor == 0u) { ctx.lo = 0xFFFFFFFFu; ctx.hi = dividend; } "
                << "else { ctx.lo = dividend / divisor; ctx.hi = dividend % divisor; } }\n";
        }
        break;
    case psprecomp::OpcodeKind::Mfc1:
        out << "    ctx.set_gpr(" << d.rt << ", std::bit_cast<std::uint32_t>(ctx.fpr[" << d.rd << "]));\n";
        break;
    case psprecomp::OpcodeKind::Mtc1:
        out << "    ctx.fpr[" << d.rd << "] = std::bit_cast<float>(" << reg(d.rt) << ");\n";
        break;
    case psprecomp::OpcodeKind::Cfc1:
        if (d.rd == 31u) out << "    ctx.set_gpr(" << d.rt << ", ctx.fcr31);\n";
        else out << "    rt.unsupported(" << psprecomp::hex32(pc) << "u, " << psprecomp::hex32(d.word) << "u, \"unsupported CFC1 control register\"); return;\n";
        break;
    case psprecomp::OpcodeKind::Ctc1:
        if (d.rd == 31u) out << "    ctx.fcr31 = " << reg(d.rt) << " & 0x0181FFFFu;\n";
        else out << "    rt.unsupported(" << psprecomp::hex32(pc) << "u, " << psprecomp::hex32(d.word) << "u, \"unsupported CTC1 control register\"); return;\n";
        break;
    case psprecomp::OpcodeKind::AddS:
        out << "    ctx.fpr[" << d.sa << "] = ctx.fpr[" << d.rd << "] + ctx.fpr[" << d.rt << "];\n";
        break;
    case psprecomp::OpcodeKind::SubS:
        out << "    ctx.fpr[" << d.sa << "] = ctx.fpr[" << d.rd << "] - ctx.fpr[" << d.rt << "];\n";
        break;
    case psprecomp::OpcodeKind::MulS:
        out << "    { const float fs = ctx.fpr[" << d.rd << "]; const float ft = ctx.fpr[" << d.rt << "]; "
            << "if ((std::isinf(fs) && ft == 0.0f) || (std::isinf(ft) && fs == 0.0f)) ctx.set_fpr_bits(" << d.sa << ", 0x7FC00000u); "
            << "else ctx.fpr[" << d.sa << "] = fs * ft; }\n";
        break;
    case psprecomp::OpcodeKind::DivS:
        out << "    ctx.fpr[" << d.sa << "] = ctx.fpr[" << d.rd << "] / ctx.fpr[" << d.rt << "];\n";
        break;
    case psprecomp::OpcodeKind::SqrtS:
        out << "    ctx.fpr[" << d.sa << "] = std::sqrt(ctx.fpr[" << d.rd << "]);\n";
        break;
    case psprecomp::OpcodeKind::AbsS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpr_bits(" << d.rd << ") & 0x7FFFFFFFu);\n";
        break;
    case psprecomp::OpcodeKind::MovS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpr_bits(" << d.rd << "));\n";
        break;
    case psprecomp::OpcodeKind::NegS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpr_bits(" << d.rd << ") ^ 0x80000000u);\n";
        break;
    case psprecomp::OpcodeKind::RoundWS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpu_float_to_word(ctx.fpr[" << d.rd << "], 0u));\n";
        break;
    case psprecomp::OpcodeKind::TruncWS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpu_float_to_word(ctx.fpr[" << d.rd << "], 1u));\n";
        break;
    case psprecomp::OpcodeKind::CeilWS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpu_float_to_word(ctx.fpr[" << d.rd << "], 2u));\n";
        break;
    case psprecomp::OpcodeKind::FloorWS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpu_float_to_word(ctx.fpr[" << d.rd << "], 3u));\n";
        break;
    case psprecomp::OpcodeKind::CvtWS:
        out << "    ctx.set_fpr_bits(" << d.sa << ", ctx.fpu_float_to_word(ctx.fpr[" << d.rd << "], 4u));\n";
        break;
    case psprecomp::OpcodeKind::CvtSW:
        out << "    ctx.fpr[" << d.sa << "] = static_cast<float>(static_cast<std::int32_t>(ctx.fpr_bits(" << d.rd << ")));\n";
        break;
    case psprecomp::OpcodeKind::FpuCompare: {
        const std::uint32_t condition = d.word & 0xFu;
        const std::string fs = "ctx.fpr[" + std::to_string(d.rd) + "]";
        const std::string ft = "ctx.fpr[" + std::to_string(d.rt) + "]";
        const std::string unordered = "(std::isnan(" + fs + ") || std::isnan(" + ft + "))";
        std::string expression;
        switch (condition) {
        case 0u: case 8u: expression = "false"; break;
        case 1u: case 9u: expression = unordered; break;
        case 2u: case 10u: expression = "(!" + unordered + " && " + fs + " == " + ft + ")"; break;
        case 3u: case 11u: expression = "(" + unordered + " || " + fs + " == " + ft + ")"; break;
        case 4u: case 12u: expression = "(" + fs + " < " + ft + ")"; break;
        case 5u: case 13u: expression = "(" + unordered + " || " + fs + " < " + ft + ")"; break;
        case 6u: case 14u: expression = "(" + fs + " <= " + ft + ")"; break;
        default: expression = "(" + unordered + " || " + fs + " <= " + ft + ")"; break;
        }
        out << "    ctx.set_fpu_condition(" << expression << ");\n";
        break;
    }
    case psprecomp::OpcodeKind::Vflush:
        if ((d.word & 0xFFFF0000u) == 0xFFFF0000u) {
            out << "    // vflush: architectural no-op that retains VFPU prefixes\n";
        } else {
            out << "    ctx.eat_vfpu_prefixes(); // VFPU sync/no-op consumes prefixes\n";
        }
        break;
    case psprecomp::OpcodeKind::Vpfx: {
        const std::uint32_t control = (d.word >> 24u) & 3u;
        std::uint32_t data = d.word & 0x000FFFFFu;
        if (control == 2u) data &= 0x00000FFFu;
        out << "    ctx.vfpu_ctrl[" << control << "u] = " << psprecomp::hex32(data) << "u;\n";
        break;
    }
    case psprecomp::OpcodeKind::Viim: {
        const std::uint32_t destination = (d.word >> 16u) & 0x7Fu;
        const std::int32_t immediate = static_cast<std::int16_t>(d.word & 0xFFFFu);
        out << "    { const float vfpu_value[1]{static_cast<float>(" << immediate << ")};\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_value, " << destination << "u, 1u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vfim: {
        const std::uint32_t destination = (d.word >> 16u) & 0x7Fu;
        const std::uint32_t half = d.word & 0xFFFFu;
        out << "    { const std::uint16_t vfpu_half = " << half << "u;\n"
            << "      const std::uint32_t vfpu_sign = static_cast<std::uint32_t>(vfpu_half & 0x8000u) << 16u;\n"
            << "      std::uint32_t vfpu_exponent = (vfpu_half >> 10u) & 0x1Fu;\n"
            << "      std::uint32_t vfpu_mantissa = vfpu_half & 0x03FFu;\n"
            << "      std::uint32_t vfpu_bits = 0u;\n"
            << "      if (vfpu_exponent == 0u) {\n"
            << "        if (vfpu_mantissa == 0u) vfpu_bits = vfpu_sign;\n"
            << "        else {\n"
            << "          std::uint32_t shift = 0u;\n"
            << "          while ((vfpu_mantissa & 0x0400u) == 0u) { vfpu_mantissa <<= 1u; ++shift; }\n"
            << "          vfpu_mantissa &= 0x03FFu;\n"
            << "          vfpu_bits = vfpu_sign | ((113u - shift) << 23u) | (vfpu_mantissa << 13u);\n"
            << "        }\n"
            << "      } else if (vfpu_exponent == 31u) {\n"
            << "        vfpu_bits = vfpu_sign | 0x7F800000u | (vfpu_mantissa << 13u);\n"
            << "      } else {\n"
            << "        vfpu_bits = vfpu_sign | ((vfpu_exponent + 112u) << 23u) | (vfpu_mantissa << 13u);\n"
            << "      }\n"
            << "      const float vfpu_value[1]{std::bit_cast<float>(vfpu_bits)};\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_value, " << destination << "u, 1u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vf2h: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vf2h(" << destination << "u, " << source << "u, "
            << length << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vh2f: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t source_length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vh2f(" << destination << "u, " << source << "u, "
            << source_length << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vf2i: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t immediate = (d.word >> 16u) & 31u;
        const std::uint32_t mode = (d.word >> 21u) & 31u;
        out << "    { float vfpu_s[4]{}; std::int32_t vfpu_d[4]{};\n"
            << "      ctx.read_vfpu_vector(vfpu_s, " << source << "u, " << length << "u);\n"
            << "      ctx.apply_vfpu_source_prefix(vfpu_s, " << length << "u, 0u);\n"
            << "      const float vfpu_scale = std::ldexp(1.0f, static_cast<int>(" << immediate << "u));\n"
            << "      for (std::uint32_t vfpu_i = 0; vfpu_i < " << length << "u; ++vfpu_i) {\n"
            << "        if (std::isnan(vfpu_s[vfpu_i])) { vfpu_d[vfpu_i] = std::numeric_limits<std::int32_t>::max(); continue; }\n"
            << "        const double vfpu_scaled = static_cast<double>(vfpu_s[vfpu_i] * vfpu_scale);\n"
            << "        if (vfpu_scaled > static_cast<double>(std::numeric_limits<std::int32_t>::max())) vfpu_d[vfpu_i] = std::numeric_limits<std::int32_t>::max();\n"
            << "        else if (vfpu_scaled <= static_cast<double>(std::numeric_limits<std::int32_t>::min())) vfpu_d[vfpu_i] = std::numeric_limits<std::int32_t>::min();\n"
            << "        else { double vfpu_rounded = 0.0;\n"
            << "          switch (" << mode << "u) {\n"
            << "          case 16u: vfpu_rounded = psprecomp::AllegrexContext::round_ties_to_even(vfpu_scaled); break;\n"
            << "          case 17u: vfpu_rounded = std::trunc(vfpu_scaled); break;\n"
            << "          case 18u: vfpu_rounded = std::ceil(vfpu_scaled); break;\n"
            << "          default: vfpu_rounded = std::floor(vfpu_scaled); break;\n"
            << "          }\n"
            << "          vfpu_d[vfpu_i] = static_cast<std::int32_t>(vfpu_rounded);\n"
            << "        }\n"
            << "      }\n"
            << "      const std::uint32_t vfpu_destination_prefix = ctx.vfpu_ctrl[2];\n"
            << "      for (std::uint32_t vfpu_i = 0; vfpu_i < " << length << "u; ++vfpu_i) {\n"
            << "        if (((vfpu_destination_prefix >> (8u + vfpu_i)) & 1u) == 0u)\n"
            << "          ctx.vfpu[psprecomp::AllegrexContext::vfpu_vector_lane_index(" << destination << "u, " << length << "u, vfpu_i)] = std::bit_cast<float>(static_cast<std::uint32_t>(vfpu_d[vfpu_i]));\n"
            << "      }\n"
            << "      ctx.eat_vfpu_prefixes(); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vi2f: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t immediate = (d.word >> 16u) & 31u;
        out << "    { float vfpu_s[4]{}, vfpu_d[4]{};\n"
            << "      ctx.read_vfpu_vector(vfpu_s, " << source << "u, " << length << "u);\n"
            << "      ctx.apply_vfpu_source_prefix(vfpu_s, " << length << "u, 0u);\n"
            << "      const float vfpu_scale = std::ldexp(1.0f, -static_cast<int>(" << immediate << "u));\n"
            << "      for (std::uint32_t vfpu_i = 0; vfpu_i < " << length << "u; ++vfpu_i) {\n"
            << "        const auto vfpu_integer = static_cast<std::int32_t>(std::bit_cast<std::uint32_t>(vfpu_s[vfpu_i]));\n"
            << "        vfpu_d[vfpu_i] = static_cast<float>(vfpu_integer) * vfpu_scale;\n"
            << "      }\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_d, " << destination << "u, " << length << "u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vx2i: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t source_length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t operation = (d.word >> 16u) & 3u;
        out << "    ctx.execute_vfpu_vx2i(" << destination << "u, " << source << "u, "
            << source_length << "u, " << operation << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vi2x: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t source_length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t operation = ((d.word >> 16u) & 31u) - 28u;
        out << "    ctx.execute_vfpu_vi2x(" << destination << "u, " << source << "u, "
            << source_length << "u, " << operation << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Mtv:
        out << "    ctx.set_vfpu_scalar_bits(" << (d.word & 0xFFu) << "u, " << reg(d.rt) << ");\n";
        break;
    case psprecomp::OpcodeKind::Mfv:
        out << "    ctx.set_gpr(" << d.rt << ", ctx.vfpu_scalar_bits(" << (d.word & 0xFFu) << "u));\n";
        break;
    case psprecomp::OpcodeKind::VmidT: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t side = size_code + 1u;
        out << "    ctx.execute_vfpu_matrix_init(" << (d.word & 0x7Fu) << "u, " << side << "u, 3u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vmmov: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t side = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vmmov(" << destination << "u, " << source << "u, "
            << side << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::VfpuMatrixInit: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t side = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t operation = (d.word >> 16u) & 15u;
        out << "    ctx.execute_vfpu_matrix_init(" << destination << "u, " << side << "u, "
            << operation << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vidt: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t offset_mask = length >= 3u ? 3u : 1u;
        const std::uint32_t one_lane = destination & offset_mask;
        out << "    { float vfpu_value[4]{}; vfpu_value[" << one_lane << "u] = 1.0f;\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_value, " << destination
            << "u, " << length << "u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vtfm: {
        const std::uint32_t side = ((d.word >> 23u) & 3u) + 1u;
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t input_length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        out << "    { float vfpu_matrix[16]{}, vfpu_target_raw[4]{}, vfpu_target[4]{}, vfpu_result[4]{};\n"
            << "      ctx.read_vfpu_matrix(vfpu_matrix, " << source << "u, " << side << "u);\n"
            << "      ctx.read_vfpu_vector(vfpu_target_raw, " << target << "u, " << side << "u);\n"
            << "      constexpr std::uint32_t vfpu_side = " << side << "u;\n"
            << "      constexpr std::uint32_t vfpu_input_length = " << input_length << "u;\n"
            << "      for (std::uint32_t i = 0; i < 4u; ++i) vfpu_target[i] = i < vfpu_input_length ? vfpu_target_raw[i] : 0.0f;\n"
            << "      if (vfpu_side - 1u >= vfpu_input_length) vfpu_target[vfpu_side - 1u] = 1.0f;\n"
            << "      for (std::uint32_t row = 0; row + 1u < vfpu_side; ++row) {\n"
            << "        float sum = 0.0f;\n"
            << "        for (std::uint32_t column = 0; column < vfpu_side; ++column) sum += vfpu_matrix[row * 4u + column] * vfpu_target[column];\n"
            << "        vfpu_result[row] = sum;\n"
            << "      }\n"
            << "      float vfpu_final_row[4]{vfpu_matrix[(vfpu_side - 1u) * 4u + 0u], vfpu_matrix[(vfpu_side - 1u) * 4u + 1u],\n"
            << "                              vfpu_matrix[(vfpu_side - 1u) * 4u + 2u], vfpu_matrix[(vfpu_side - 1u) * 4u + 3u]};\n"
            << "      ctx.apply_vfpu_source_prefix(vfpu_final_row, 4u, 0u);\n"
            << "      ctx.apply_vfpu_source_prefix(vfpu_target, 4u, 1u);\n"
            << "      for (std::uint32_t column = 0; column < 4u; ++column) vfpu_result[vfpu_side - 1u] += vfpu_final_row[column] * vfpu_target[column];\n"
            << "      const std::uint32_t vfpu_destination_prefix = ctx.vfpu_ctrl[2];\n"
            << "      const std::uint32_t vfpu_last_lane = vfpu_side - 1u;\n"
            << "      ctx.vfpu_ctrl[2] = ((vfpu_destination_prefix & (1u << 8u)) << vfpu_last_lane) |\n"
            << "                         ((vfpu_destination_prefix & 3u) << (vfpu_last_lane * 2u));\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_result, " << destination << "u, vfpu_side); }\n";
        break;
    }
    case psprecomp::OpcodeKind::VfpuVectorInit: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const bool one = (((d.word >> 16u) & 31u) == 7u);
        out << "    { float vfpu_value[4]{" << (one ? "1.0f, 1.0f, 1.0f, 1.0f" : "") << "};\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_value, " << destination
            << "u, " << length << "u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vmmul: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t side = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        out << "    { float vfpu_s[16]{}, vfpu_t[16]{}, vfpu_d[16]{};\n"
            << "      ctx.read_vfpu_matrix(vfpu_s, " << source << "u, " << side << "u);\n"
            << "      ctx.read_vfpu_matrix(vfpu_t, " << target << "u, " << side << "u);\n"
            << "      for (std::uint32_t a = 0; a < " << side << "u; ++a) {\n"
            << "        for (std::uint32_t b = 0; b < " << side << "u; ++b) {\n"
            << "          float sum = 0.0f;\n"
            << "          for (std::uint32_t c = 0; c < " << side << "u; ++c) sum += vfpu_s[b * 4u + c] * vfpu_t[a * 4u + c];\n"
            << "          vfpu_d[a * 4u + b] = sum;\n"
            << "        }\n"
            << "      }\n"
            << "      ctx.write_vfpu_matrix(vfpu_d, " << destination << "u, " << side << "u);\n"
            << "      ctx.eat_vfpu_prefixes(); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vmscl: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t side = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vmscl(" << destination << "u, " << source << "u, "
            << target << "u, " << side << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vrot: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t immediate = (d.word >> 16u) & 31u;
        out << "    ctx.execute_vfpu_vrot(" << destination << "u, " << source << "u, "
            << length << "u, " << immediate << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vocp: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vocp(" << destination << "u, " << source << "u, "
            << length << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::VfpuHorizontal: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const bool average = ((d.word >> 16u) & 31u) == 7u;
        out << "    ctx.execute_vfpu_horizontal(" << destination << "u, " << source << "u, "
            << length << "u, " << (average ? "true" : "false") << ");\n";
        break;
    }
    case psprecomp::OpcodeKind::VfpuVec3: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        const std::uint32_t major = d.word >> 26u;
        const std::uint32_t operation = major == 0x19u ? 2u : ((d.word >> 23u) & 7u);
        const char *expression = operation == 0u ? "vfpu_s[i] + vfpu_t[i]"
                               : operation == 1u ? "vfpu_s[i] - vfpu_t[i]"
                               : operation == 2u ? "vfpu_s[i] * vfpu_t[i]"
                                                 : "vfpu_s[i] / vfpu_t[i]";
        out << "    { float vfpu_s[4]{}, vfpu_t[4]{}, vfpu_d[4]{};\n"
            << "      ctx.read_vfpu_vector_with_source_prefix(vfpu_s, " << source << "u, " << length << "u, 0u);\n"
            << "      ctx.read_vfpu_vector_with_source_prefix(vfpu_t, " << target << "u, " << length << "u, 1u);\n"
            << "      for (std::uint32_t i = 0; i < " << length << "u; ++i) vfpu_d[i] = " << expression << ";\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_d, " << destination << "u, " << length << "u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vdot: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vdot(" << destination << "u, " << source << "u, "
            << target << "u, " << length << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vhdp: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vhdp(" << destination << "u, " << source << "u, "
            << target << "u, " << length << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::VcrossQuat: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        out << "    ctx.execute_vfpu_cross_quat(" << destination << "u, " << source << "u, "
            << target << "u, " << length << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vminmax: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        const bool maximum = ((d.word >> 23u) & 7u) == 3u;
        out << "    ctx.execute_vfpu_vminmax(" << destination << "u, " << source << "u, "
            << target << "u, " << length << "u, " << (maximum ? "true" : "false") << ");\n";
        break;
    }
    case psprecomp::OpcodeKind::VfpuCompare3: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        const std::uint32_t operation = (d.word >> 23u) & 7u;
        out << "    ctx.execute_vfpu_compare3(" << destination << "u, " << source << "u, "
            << target << "u, " << length << "u, " << operation << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vcmp: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        const std::uint32_t condition = d.word & 15u;
        out << "    ctx.execute_vfpu_vcmp(" << source << "u, " << target << "u, "
            << length << "u, " << condition << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::Vcmov: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t condition_index = (d.word >> 16u) & 7u;
        const bool move_if_false = ((d.word >> 19u) & 1u) != 0u;
        out << "    ctx.execute_vfpu_vcmov(" << destination << "u, " << source << "u, "
            << length << "u, " << condition_index << "u, "
            << (move_if_false ? "true" : "false") << ");\n";
        break;
    }
    case psprecomp::OpcodeKind::Vscl: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t target = (d.word >> 16u) & 0x7Fu;
        out << "    ctx.execute_vfpu_vscl(" << destination << "u, " << source << "u, "
            << target << "u, " << length << "u);\n";
        break;
    }
    case psprecomp::OpcodeKind::VfpuUnary: {
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t destination = d.word & 0x7Fu;
        const std::uint32_t source = (d.word >> 8u) & 0x7Fu;
        const std::uint32_t operation = (d.word >> 16u) & 31u;
        std::string expression;
        switch (operation) {
        case 0u: expression = "vfpu_s[i]"; break;
        case 1u: expression = "std::fabs(vfpu_s[i])"; break;
        case 2u: expression = "-vfpu_s[i]"; break;
        case 4u: expression = "vfpu_s[i] <= 0.0f ? 0.0f : (vfpu_s[i] > 1.0f ? 1.0f : vfpu_s[i])"; break;
        case 5u: expression = "vfpu_s[i] < -1.0f ? -1.0f : (vfpu_s[i] > 1.0f ? 1.0f : vfpu_s[i])"; break;
        case 16u: expression = "1.0f / vfpu_s[i]"; break;
        case 17u: expression = "1.0f / std::sqrt(vfpu_s[i])"; break;
        case 18u: expression = "std::sin(vfpu_s[i] * 1.57079632679489661923f)"; break;
        case 19u: expression = "std::cos(vfpu_s[i] * 1.57079632679489661923f)"; break;
        case 20u: expression = "std::exp2(vfpu_s[i])"; break;
        case 21u: expression = "std::log2(vfpu_s[i])"; break;
        case 22u: expression = "std::fabs(std::sqrt(vfpu_s[i]))"; break;
        case 23u: expression = "std::asin(vfpu_s[i]) * 0.63661977236758134308f"; break;
        case 24u: expression = "-1.0f / vfpu_s[i]"; break;
        case 26u: expression = "-std::sin(vfpu_s[i] * 1.57079632679489661923f)"; break;
        default: expression = "1.0f / std::exp2(vfpu_s[i])"; break;
        }
        out << "    { float vfpu_s[4]{}, vfpu_d[4]{};\n"
            << "      ctx.read_vfpu_vector_with_source_prefix(vfpu_s, " << source << "u, " << length << "u, 0u);\n"
            << "      for (std::uint32_t i = 0; i < " << length << "u; ++i) vfpu_d[i] = " << expression << ";\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_d, " << destination << "u, " << length << "u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Vcst: {
        static constexpr std::uint32_t constant_bits[32] = {
            0x00000000u, 0x7F7FFFFFu, 0x3FB504F3u, 0x3F3504F3u,
            0x3F906EBAu, 0x3F22F983u, 0x3EA2F983u, 0x3F490FDBu,
            0x3FC90FDBu, 0x40490FDBu, 0x402DF854u, 0x3FB8AA3Bu,
            0x3EDE5BD9u, 0x3F317218u, 0x40135D8Eu, 0x40C90FDBu,
            0x3F060A92u, 0x3E9A209Bu, 0x40549A78u, 0x3F5DB3D7u,
            0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
        };
        const std::uint32_t size_code = ((d.word >> 7u) & 1u) | (((d.word >> 15u) & 1u) << 1u);
        const std::uint32_t length = size_code + 1u;
        const std::uint32_t selector = (d.word >> 16u) & 31u;
        const std::uint32_t destination = d.word & 0x7Fu;
        out << "    { const float vfpu_constant = std::bit_cast<float>("
            << psprecomp::hex32(constant_bits[selector]) << "u);\n"
            << "      const float vfpu_value[4]{vfpu_constant, vfpu_constant, vfpu_constant, vfpu_constant};\n"
            << "      ctx.write_vfpu_vector_with_destination_prefix(vfpu_value, " << destination
            << "u, " << length << "u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Lvs: {
        const std::int32_t offset = static_cast<std::int16_t>(d.word & 0xFFFCu);
        const std::uint32_t scalar_register = ((d.word >> 16u) & 0x1Fu) | ((d.word & 3u) << 5u);
        out << "    ctx.set_vfpu_scalar_bits(" << scalar_register << "u, rt.memory().aot_load32("
            << reg(d.rs) << " + static_cast<std::uint32_t>(" << offset << ")));\n";
        break;
    }
    case psprecomp::OpcodeKind::Svs: {
        const std::int32_t offset = static_cast<std::int16_t>(d.word & 0xFFFCu);
        const std::uint32_t scalar_register = ((d.word >> 16u) & 0x1Fu) | ((d.word & 3u) << 5u);
        out << "    rt.memory().aot_store32(" << reg(d.rs) << " + static_cast<std::uint32_t>(" << offset
            << "), ctx.vfpu_scalar_bits(" << scalar_register << "u));\n";
        break;
    }
    case psprecomp::OpcodeKind::Lvq: {
        const std::int32_t offset = static_cast<std::int16_t>(d.word & 0xFFFCu);
        const std::uint32_t vector_register = ((d.word >> 16u) & 0x1Fu) | ((d.word & 1u) << 5u);
        out << "    { const std::uint32_t vfpu_address = " << reg(d.rs) << " + static_cast<std::uint32_t>(" << offset << ");\n"
            << "      float vfpu_value[4]{\n"
            << "        std::bit_cast<float>(rt.memory().aot_load32(vfpu_address + 0u)),\n"
            << "        std::bit_cast<float>(rt.memory().aot_load32(vfpu_address + 4u)),\n"
            << "        std::bit_cast<float>(rt.memory().aot_load32(vfpu_address + 8u)),\n"
            << "        std::bit_cast<float>(rt.memory().aot_load32(vfpu_address + 12u))};\n"
            << "      ctx.write_vfpu_vector(vfpu_value, " << vector_register << "u, 4u); }\n";
        break;
    }
    case psprecomp::OpcodeKind::Svq: {
        const std::int32_t offset = static_cast<std::int16_t>(d.word & 0xFFFCu);
        const std::uint32_t vector_register = ((d.word >> 16u) & 0x1Fu) | ((d.word & 1u) << 5u);
        out << "    { float vfpu_value[4]{}; ctx.read_vfpu_vector(vfpu_value, " << vector_register << "u, 4u);\n"
            << "      const std::uint32_t vfpu_address = " << reg(d.rs) << " + static_cast<std::uint32_t>(" << offset << ");\n"
            << "      rt.memory().aot_store32(vfpu_address + 0u, std::bit_cast<std::uint32_t>(vfpu_value[0]));\n"
            << "      rt.memory().aot_store32(vfpu_address + 4u, std::bit_cast<std::uint32_t>(vfpu_value[1]));\n"
            << "      rt.memory().aot_store32(vfpu_address + 8u, std::bit_cast<std::uint32_t>(vfpu_value[2]));\n"
            << "      rt.memory().aot_store32(vfpu_address + 12u, std::bit_cast<std::uint32_t>(vfpu_value[3])); }\n";
        break;
    }
    default:
        out << "    rt.unsupported(" << psprecomp::hex32(pc) << "u, " << psprecomp::hex32(d.word)
            << "u, \"" << cpp_escape(d.mnemonic) << " not lowered yet\"); return;\n";
        break;
    }
    return out.str();
}

bool is_branch(psprecomp::OpcodeKind kind) {
    using K = psprecomp::OpcodeKind;
    switch (kind) {
    case K::Beq: case K::Bne: case K::Beql: case K::Bnel:
    case K::Blez: case K::Bgtz: case K::Blezl: case K::Bgtzl:
    case K::Bltz: case K::Bgez: case K::Bltzl: case K::Bgezl:
    case K::Bltzal: case K::Bgezal: case K::Bltzall: case K::Bgezall:
    case K::Bc1f: case K::Bc1t: case K::Bc1fl: case K::Bc1tl:
    case K::Bvf: case K::Bvt: case K::Bvfl: case K::Bvtl:
        return true;
    default:
        return false;
    }
}

bool is_likely_branch(psprecomp::OpcodeKind kind) {
    using K = psprecomp::OpcodeKind;
    return kind == K::Beql || kind == K::Bnel || kind == K::Blezl || kind == K::Bgtzl ||
           kind == K::Bltzl || kind == K::Bgezl || kind == K::Bltzall || kind == K::Bgezall ||
           kind == K::Bc1fl || kind == K::Bc1tl || kind == K::Bvfl || kind == K::Bvtl;
}

bool is_link_branch(psprecomp::OpcodeKind kind) {
    using K = psprecomp::OpcodeKind;
    return kind == K::Bltzal || kind == K::Bgezal || kind == K::Bltzall || kind == K::Bgezall;
}

std::string branch_condition(const psprecomp::DecodedInstruction &d) {
    using K = psprecomp::OpcodeKind;
    switch (d.kind) {
    case K::Beq: case K::Beql: return reg(d.rs) + " == " + reg(d.rt);
    case K::Bne: case K::Bnel: return reg(d.rs) + " != " + reg(d.rt);
    case K::Blez: case K::Blezl: return "static_cast<std::int32_t>(" + reg(d.rs) + ") <= 0";
    case K::Bgtz: case K::Bgtzl: return "static_cast<std::int32_t>(" + reg(d.rs) + ") > 0";
    case K::Bltz: case K::Bltzl: case K::Bltzal: case K::Bltzall:
        return "static_cast<std::int32_t>(" + reg(d.rs) + ") < 0";
    case K::Bgez: case K::Bgezl: case K::Bgezal: case K::Bgezall:
        return "static_cast<std::int32_t>(" + reg(d.rs) + ") >= 0";
    case K::Bc1f: case K::Bc1fl: return "!ctx.fpu_condition()";
    case K::Bc1t: case K::Bc1tl: return "ctx.fpu_condition()";
    case K::Bvf: case K::Bvfl: {
        const std::uint32_t condition_index = (d.word >> 18u) & 7u;
        return "((ctx.vfpu_ctrl[3] >> " + std::to_string(condition_index) + "u) & 1u) == 0u";
    }
    case K::Bvt: case K::Bvtl: {
        const std::uint32_t condition_index = (d.word >> 18u) & 7u;
        return "((ctx.vfpu_ctrl[3] >> " + std::to_string(condition_index) + "u) & 1u) != 0u";
    }
    default: return "false";
    }
}

// Generated symbols are address based so a single function can be found,
// breakpointed, recompiled or replaced without knowing its index in the
// corpus: psp_func_<addr> is the dispatchable outer wrapper and
// psp_body_<addr> is the dense-entry body it calls.  Overlay modules keep the
// same shape with their slug inserted (psp_func_memorycard_08AB5ED8).
std::string generated_symbol(const char *prefix, const std::string &slug,
                             std::uint32_t address) {
    std::ostringstream name;
    name << prefix;
    if (!slug.empty()) name << slug << '_';
    name << psprecomp::hex32(address).substr(2);
    return name.str();
}

std::string generated_unit_cpp_name(const std::string &slug, std::uint32_t address) {
    return generated_symbol("psp_func_", slug, address);
}

std::string generated_unit_cpp_entry_name(const std::string &slug, std::uint32_t address) {
    return generated_symbol("psp_body_", slug, address);
}

std::string generated_part_file_name(std::size_t part) {
    std::ostringstream name;
    name << "generated_part_" << std::setfill('0') << std::setw(4) << part << ".cpp";
    return name.str();
}

std::string generated_part_register_name(const std::string &slug, std::size_t part) {
    std::ostringstream name;
    name << "register_generated_part_";
    if (!slug.empty()) name << slug << '_';
    name << std::setfill('0') << std::setw(4) << part;
    return name.str();
}

std::string direct_unit_chain_expression(
    std::uint32_t unit, std::uint32_t target,
    const std::map<std::uint32_t, std::uint16_t> *direct_entry_ids,
    std::set<std::uint32_t> *referenced_units,
    const std::vector<std::uint32_t> *unit_starts,
    const std::string &slug) {
    if (referenced_units != nullptr) referenced_units->insert(unit);
    if (unit_starts != nullptr && unit < unit_starts->size()) {
        const std::uint32_t unit_address = (*unit_starts)[unit];
        if (direct_entry_ids != nullptr) {
            const auto found = direct_entry_ids->find(target);
            if (found != direct_entry_ids->end() && found->second != 0u) {
                return "rt.invoke_chained_direct<&" +
                    generated_unit_cpp_entry_name(slug, unit_address) + ", " +
                    std::to_string(unit) + "u, " + std::to_string(found->second) + "u, " +
                    psprecomp::hex32(target) + "u>(ctx, &aot_mem)";
            }
        }
        return "rt.invoke_chained_direct<&" + generated_unit_cpp_name(slug, unit_address) +
            ", " + std::to_string(unit) + "u>(ctx, &aot_mem)";
    }
    return "false";
}

struct GeneratedFunctionInput {
    std::string name;
    std::uint32_t address{};
    std::set<std::uint32_t> instructions;
    std::set<std::uint32_t> entry_labels;
    const std::map<std::uint32_t, std::uint16_t> *direct_entry_ids{};
    const std::set<std::uint32_t> *import_stubs{};
    // Direcciones de inicio de unidad ordenadas (el indice es el id de unidad de
    // generated_units.hpp) y conjunto de PCs cubiertos por el analisis. Ambos
    // resuelven a que unidad pertenece un destino fijo. Sin particion por
    // semillas (llamadas manuales) quedan nulos y todo va por PC exacto.
    const std::vector<std::uint32_t> *unit_starts{};
    const std::set<std::uint32_t> *covered_labels{};
    // Unidades destino de los encadenados directos que emite esta unidad. El
    // fichero generado declara solo esas entradas: incluir generated_units.hpp
    // (una declaracion por unidad, ~1,9 MB) costaba ~3 s de compilacion por TU.
    std::set<std::uint32_t> *referenced_units{};
    // Prefijo de modulo para overlays ("" en el EBOOT). Mantiene los simbolos
    // unicos cuando varios overlays comparten ventana de carga.
    const std::string *symbol_slug{};
};

constexpr std::uint32_t kNoGeneratedUnit = 0xFFFFFFFFu;

// Unidad que contiene `pc` con la particion por semillas, o kNoGeneratedUnit.
std::uint32_t unit_index_for_pc(const GeneratedFunctionInput &function, std::uint32_t pc) {
    if (function.unit_starts == nullptr || function.covered_labels == nullptr) return kNoGeneratedUnit;
    if (!function.covered_labels->contains(pc)) return kNoGeneratedUnit;
    const auto &starts = *function.unit_starts;
    const auto it = std::upper_bound(starts.begin(), starts.end(), pc);
    if (it == starts.begin()) return kNoGeneratedUnit;
    return static_cast<std::uint32_t>((it - starts.begin()) - 1);
}

void emit_target(std::ostringstream &body, std::uint32_t target,
                 const std::set<std::uint32_t> &labels, const char *indent,
                 const GeneratedFunctionInput &function) {
    if (labels.contains(target)) {
        body << indent << "goto L_" << psprecomp::hex32(target).substr(2) << ";\n";
        return;
    }

    // A fixed J/JAL to a PSP import must return to the outer dispatcher.
    // Trying the generated-unit chain first is guaranteed to fail because import
    // registration deliberately poisons/replaces that exact PC, and these stubs
    // are frequently hot in real titles. Emit the minimal correct handoff directly.
    if (function.import_stubs != nullptr && function.import_stubs->contains(target)) {
        body << indent << "ctx.pc = " << psprecomp::hex32(target) << "u; return;\n";
        return;
    }

    // Cross-unit fixed edge: con una unidad por funcion el destino resuelve a su
    // unidad por la lista de semillas (no por span fijo) y el id de entrada ya
    // se conoce en tiempo de compilacion, asi que el camino comun evita la tabla
    // grande por PC del Runtime. Si el PC no es una entrada conocida (o el
    // destino no esta cubierto) se deja el PC exacto y decide el Runtime.
    const std::uint32_t unit = unit_index_for_pc(function, target);
    const bool direct_entry = function.direct_entry_ids != nullptr &&
        function.direct_entry_ids->contains(target);
    if (unit != kNoGeneratedUnit && direct_entry) {
        body << indent << "(void)"
             << direct_unit_chain_expression(unit, target, function.direct_entry_ids,
                                             function.referenced_units,
                                             function.unit_starts,
                                             *function.symbol_slug)
             << "; return;\n";
    } else {
        body << indent << "ctx.pc = " << psprecomp::hex32(target)
             << "u; (void)rt.invoke_chained_call(ctx, &aot_mem); return;\n";
    }
}

std::string emit_function_source(const GeneratedFunctionInput &function,
                                 const psprecomp::GuestMemory &memory,
                                 const std::string &cpp_name,
                                 const std::string &entry_name) {
    std::ostringstream body;

    // Unit entry dispatch.  A `switch (ctx.pc)` over several hundred sparse
    // guest addresses compiles to a branch tree, and every outer dispatch pays
    // for it.  When the entries fit a bounded window we emit a dense
    // offset -> contiguous id table instead, so the switch covers 1..N with no
    // holes and lowers to a single jump table: two loads and one indirect jump.
    // The guarded offset/alignment test keeps the accepted PC set identical to
    // the exact comparisons it replaces.
    constexpr std::uint64_t kMaximumDenseSlots = 8192u;
    const bool dense_dispatch = !function.entry_labels.empty() &&
        (static_cast<std::uint64_t>(*function.entry_labels.rbegin() - *function.entry_labels.begin()) / 4u + 1u)
            <= kMaximumDenseSlots;
    const std::uint32_t dense_base = function.entry_labels.empty() ? 0u : *function.entry_labels.begin();
    const std::uint32_t dense_span = function.entry_labels.empty()
        ? 0u
        : (*function.entry_labels.rbegin() - dense_base) + 4u;
    const std::string table_name = "kEntryIds_" + cpp_name;

    if (dense_dispatch) {
        std::map<std::uint32_t, std::uint32_t> id_by_label;
        std::uint32_t next_id = 1u;
        for (const auto label : function.entry_labels) id_by_label[label] = next_id++;

        body << "static const std::uint16_t " << table_name << "[" << (dense_span / 4u) << "] = {";
        for (std::uint32_t offset = 0u; offset < dense_span; offset += 4u) {
            const auto found = id_by_label.find(dense_base + offset);
            if ((offset / 4u) % 32u == 0u) body << "\n   ";
            body << ' ' << (found != id_by_label.end() ? found->second : 0u) << ',';
        }
        body << "\n};\n";

        body << "void " << entry_name << "(Runtime &rt, AllegrexContext &ctx, std::uint16_t direct_entry_id, GuestMemory::AotFastView &aot_mem) {\n"
             << "    std::uint32_t jump_target = 0u;\n"
             << "    std::uint32_t local_transfers = 0u;\n"
             << "    std::uint32_t local_pc = ctx.pc;\n"
             << "    std::uint32_t entry_id = direct_entry_id;\n"
             << "LOCAL_DISPATCH:\n"
             << "    {\n"
             << "    if (entry_id == 0u) {\n"
             << "        const std::uint32_t entry_delta = local_pc - " << psprecomp::hex32(dense_base) << "u;\n"
             << "        entry_id = (entry_delta < " << dense_span
             << "u && (entry_delta & 3u) == 0u) ? " << table_name << "[entry_delta >> 2u] : 0u;\n"
             << "    }\n"
             << "    switch (entry_id) {\n";
        for (const auto label : function.entry_labels) {
            body << "    case " << id_by_label[label] << "u: goto L_"
                 << psprecomp::hex32(label).substr(2) << ";\n";
        }
        body << "    default:\n"
             // Con particion por semillas varias unidades comparten pagina de
             // 512 B, asi que el mapa de paginas del Runtime puede entrar aqui con
             // un PC que no es entrada de esta unidad. No es un error: se sale sin
             // tocar ctx.pc y el dispatcher resuelve el PC exacto (y solo si
             // tampoco existe ahi se detiene). Un fallo real de entrada interna
             // (local_transfers != 0) sigue materializando local_pc.
             << "        if (local_transfers != 0u) ctx.pc = local_pc;\n"
             << "        return;\n"
             << "    }\n"
             << "    }\n";
    } else {
        body << "void " << entry_name << "(Runtime &rt, AllegrexContext &ctx, std::uint16_t direct_entry_id, GuestMemory::AotFastView &aot_mem) {\n"
             << "    std::uint32_t jump_target = 0u;\n"
             << "    std::uint32_t local_transfers = 0u;\n"
             << "    std::uint32_t local_pc = ctx.pc;\n"
             << "    std::uint32_t entry_id = direct_entry_id;\n"
             << "LOCAL_DISPATCH:\n"
             << "    switch (local_pc) {\n";
        for (const auto label : function.entry_labels) {
            body << "    case " << psprecomp::hex32(label) << "u: goto L_"
                 << psprecomp::hex32(label).substr(2) << ";\n";
        }
        body << "    default:\n"
             << "        if (local_transfers != 0u) ctx.pc = local_pc;\n"
             << "        return;\n"
             << "    }\n";
    }

    for (const auto block_start : function.entry_labels) {
        body << "L_" << psprecomp::hex32(block_start).substr(2) << ":\n";
        std::uint32_t pc = block_start;
        while (function.instructions.contains(pc)) {
            if (pc != block_start && function.entry_labels.contains(pc)) {
                body << "    goto L_" << psprecomp::hex32(pc).substr(2) << ";\n";
                break;
            }

            const auto decoded = psprecomp::decode_allegrex(memory.load32(pc));
            if (decoded.has_delay_slot()) {
                const auto slot = psprecomp::decode_allegrex(memory.load32(pc + 4u));
                if (slot.is_control_flow()) {
                    body << "    rt.unsupported(" << psprecomp::hex32(pc + 4u) << "u, "
                         << psprecomp::hex32(slot.word)
                         << "u, \"control flow in delay slot\"); return;\n";
                    break;
                }

                if (is_branch(decoded.kind)) {
                    const std::uint32_t target = pc + 4u + static_cast<std::uint32_t>(
                        static_cast<std::int32_t>(decoded.immediate) * 4);
                    const std::uint32_t fallthrough = pc + 8u;
                    const bool likely_branch = is_likely_branch(decoded.kind);
                    const std::string condition = branch_condition(decoded);
                    if (is_link_branch(decoded.kind)) {
                        body << "    ctx.set_gpr(31, " << psprecomp::hex32(pc + 8u) << "u);\n";
                    }
                    if (likely_branch) {
                        body << "    if (" << condition << ") {\n"
                             << emit_regular(slot, pc + 4u);
                        emit_target(body, target, function.entry_labels, "        ", function);
                        body << "    }\n";
                        emit_target(body, fallthrough, function.entry_labels, "    ", function);
                    } else {
                        body << "    { const bool branch_taken = " << condition << ";\n"
                             << emit_regular(slot, pc + 4u)
                             << "      if (branch_taken) {\n";
                        emit_target(body, target, function.entry_labels, "          ", function);
                        body << "      }\n";
                        emit_target(body, fallthrough, function.entry_labels, "      ", function);
                        body << "    }\n";
                    }
                } else if (decoded.kind == psprecomp::OpcodeKind::J ||
                           decoded.kind == psprecomp::OpcodeKind::Jal) {
                    const std::uint32_t target = ((pc + 4u) & 0xF0000000u) | (decoded.target << 2u);
                    if (decoded.kind == psprecomp::OpcodeKind::Jal) {
                        body << "    ctx.set_gpr(31, " << psprecomp::hex32(pc + 8u) << "u);\n";
                    }
                    body << emit_regular(slot, pc + 4u);
                    if (decoded.kind == psprecomp::OpcodeKind::J) {
                        emit_target(body, target, function.entry_labels, "    ", function);
                    } else if (function.entry_labels.contains(target)) {
                        // Fixed same-unit JAL: the destination is already a C++
                        // label. Going through ctx.pc + LOCAL_DISPATCH needlessly
                        // re-decodes a dense entry id and burns the local-transfer
                        // counter. The delay slot and $ra write have already run.
                        body << "    goto L_" << psprecomp::hex32(target).substr(2) << ";\n";
                    } else {
                        // Cross-unit call. PSP import stubs are deliberate outer-
                        // dispatcher boundaries; do not pay a guaranteed-failing
                        // generated-unit chain attempt before reaching them.
                        const std::uint32_t return_pc = pc + 8u;
                        const bool target_is_import = function.import_stubs != nullptr &&
                            function.import_stubs->contains(target);
                        if (target_is_import) {
                            body << "    ctx.pc = " << psprecomp::hex32(target) << "u;\n"
                                 << "    return;\n";
                            break;
                        }
                        // Otherwise run the callee inline and resume locally only
                        // if it came back to our return address.
                        const std::uint32_t target_unit = unit_index_for_pc(function, target);
                        // Solo encadenar si el destino es una entrada conocida:
                        // los destinos en ventanas de overlay o fuera de
                        // covered_labels van por PC exacto y decide el Runtime.
                        const bool direct_unit = target_unit != kNoGeneratedUnit &&
                            function.direct_entry_ids != nullptr &&
                            function.direct_entry_ids->contains(target);
                        if (!direct_unit)
                            body << "    ctx.pc = " << psprecomp::hex32(target) << "u;\n";
                        if (function.entry_labels.contains(return_pc)) {
                            body << "    if (";
                            if (direct_unit)
                                body << direct_unit_chain_expression(target_unit, target, function.direct_entry_ids, function.referenced_units, function.unit_starts, *function.symbol_slug);
                            else
                                body << "rt.invoke_chained_call(ctx, &aot_mem)";
                            body << " && ctx.pc == " << psprecomp::hex32(return_pc)
                                 << "u) goto L_" << psprecomp::hex32(return_pc).substr(2) << ";\n";
                        } else {
                            if (direct_unit)
                                body << "    (void)" << direct_unit_chain_expression(target_unit, target, function.direct_entry_ids, function.referenced_units, function.unit_starts, *function.symbol_slug) << ";\n";
                            else
                                body << "    (void)rt.invoke_chained_call(ctx, &aot_mem);\n";
                        }
                        body << "    return;\n";
                    }
                } else {
                    const std::uint32_t link = decoded.rd == 0u ? 31u : decoded.rd;
                    body << "    jump_target = " << reg(decoded.rs) << ";\n";
                    if (decoded.kind == psprecomp::OpcodeKind::Jalr) {
                        body << "    ctx.set_gpr(" << link << ", " << psprecomp::hex32(pc + 8u) << "u);\n";
                    }
                    body << emit_regular(slot, pc + 4u);
                    if (decoded.kind == psprecomp::OpcodeKind::Jalr) {
                        // Indirect call: same bounded chaining as a direct one.
                        // The runtime rejects import wrappers, so a JALR into
                        // the kernel still leaves through the dispatcher.
                        const std::uint32_t return_pc = pc + 8u;
                        body << "    ctx.pc = jump_target;\n";
                        if (function.entry_labels.contains(return_pc)) {
                            body << "    if (rt.invoke_chained_call(ctx, &aot_mem) && ctx.pc == "
                                 << psprecomp::hex32(return_pc) << "u) goto L_"
                                 << psprecomp::hex32(return_pc).substr(2) << ";\n";
                        } else {
                            body << "    (void)rt.invoke_chained_call(ctx, &aot_mem);\n";
                        }
                        body << "    return;\n";
                    } else {
                        // Plain JR, including `jr $ra`.  A return that lands in
                        // this unit continues locally; otherwise the chained
                        // caller one frame up recognizes its return address.
                        body << "    local_pc = jump_target;\n"
                             << "    if (++local_transfers < 2048u) { entry_id = 0u; goto LOCAL_DISPATCH; }\n"
                             << "    ctx.pc = jump_target;\n"
                             << "    return;\n";
                    }
                }
                break;
            }

            if (decoded.kind == psprecomp::OpcodeKind::Syscall ||
                decoded.kind == psprecomp::OpcodeKind::Vfpu ||
                decoded.kind == psprecomp::OpcodeKind::Unsupported) {
                body << "    rt.unsupported(" << psprecomp::hex32(pc) << "u, "
                     << psprecomp::hex32(decoded.word) << "u, \""
                     << cpp_escape(decoded.mnemonic) << " not lowered yet\"); return;\n";
                break;
            }

            body << emit_regular(decoded, pc);
            const std::uint32_t next = pc + 4u;
            if (!function.instructions.contains(next)) {
                body << "    ctx.pc = " << psprecomp::hex32(next) << "u; return;\n";
                break;
            }
            if (function.entry_labels.contains(next)) {
                body << "    goto L_" << psprecomp::hex32(next).substr(2) << ";\n";
                break;
            }
            pc = next;
        }
    }
    body << "}\n\n";
    body << "void " << cpp_name << "(Runtime &rt, AllegrexContext &ctx) {\n"
         << "    auto aot_mem = rt.memory().aot_fast_view();\n"
         << "    " << entry_name << "(rt, ctx, 0u, aot_mem);\n}\n\n";
    return body.str();
}

void write_import_wrappers(std::ostream &out, const std::vector<psprecomp::PspImport> &imports) {
    for (std::size_t i = 0; i < imports.size(); ++i) {
        out << "static void import_" << i << "(Runtime &rt, AllegrexContext &ctx) {\n"
            << "    const RuntimeExecutionContextToken caller_context = capture_runtime_execution_context();\n"
            << "    const std::uint32_t import_pc = ctx.pc;\n"
            << "    const std::uint32_t return_address = ctx.gpr[31];\n"
            << "    rt.invoke_import_cached(" << i << "u, \"" << cpp_escape(imports[i].library) << "\", "
            << psprecomp::hex32(imports[i].nid) << "u, ctx);\n"
            << "    if (!rt.stopped() && runtime_execution_context_matches(caller_context) &&\n"
            << "        ctx.pc == import_pc) ctx.pc = return_address;\n"
            << "}\n\n";
    }
}

int generate_manual(const std::filesystem::path &elf_path,
                    const std::filesystem::path &csv_path,
                    const std::filesystem::path &output_path) {
    const auto elf = psprecomp::Elf32Image::from_file(elf_path);
    auto functions = load_functions(csv_path);
    const std::uint32_t load_base = psprecomp::kDefaultPspUserLoadBase;
    if (elf.is_psp_prx()) {
        for (auto &function : functions) if (function.address < load_base) function.address += load_base;
    }

    psprecomp::GuestMemory memory;
    (void)elf.load_and_relocate(memory, load_base);
    std::vector<psprecomp::PspImport> imports;
    if (const auto module = elf.find_module_info(memory, load_base)) imports = elf.scan_imports(memory, *module);

    std::ofstream out(output_path);
    if (!out) throw psprecomp::Error("Cannot create generated source");
    out << "#include \"psprecomp/runtime.hpp\"\n#include <bit>\n#include <cmath>\n#include <cstdint>\n#include <limits>\n\nnamespace psprecomp {\n";

    std::vector<GeneratedFunctionInput> generated;
    for (const auto &function : functions) {
        GeneratedFunctionInput input{function.name, function.address, {}, {}};
        const std::uint32_t end = function.address + function.size;
        for (std::uint32_t pc = function.address; pc < end;) {
            input.instructions.insert(pc);
            input.entry_labels.insert(pc);
            const auto decoded = psprecomp::decode_allegrex(memory.load32(pc));
            pc += decoded.has_delay_slot() ? 8u : 4u;
        }
        const std::string cpp_name = safe_name(input.name, input.address);
        out << emit_function_source(input, memory, cpp_name, cpp_name + "_entry");
        generated.push_back(std::move(input));
    }

    write_import_wrappers(out, imports);
    out << "void register_generated_functions(Runtime &runtime) {\n";
    for (const auto &function : generated) {
        const auto cpp_name = safe_name(function.name, function.address);
        for (const auto label : function.entry_labels) {
            out << "    runtime.register_function(" << psprecomp::hex32(label) << "u, &"
                << cpp_name << ", \"" << cpp_escape(function.name) << "\");\n";
        }
    }
    for (std::size_t i = 0; i < imports.size(); ++i) {
        out << "    runtime.register_function(" << psprecomp::hex32(imports[i].stub_address)
            << "u, &import_" << i << ", \"" << cpp_escape(imports[i].library)
            << "::" << psprecomp::hex32(imports[i].nid) << "\");\n";
    }
    out << "}\n} // namespace psprecomp\n";
    std::cout << "Generated " << functions.size() << " manual functions, " << imports.size()
              << " import wrappers into " << output_path.string() << "\n";
    return 0;
}


// Shared scanners for the literal-argument lowering passes below.  They keep the
// exact character classes and parse rules of the passes they replace so the
// spans that get rewritten (and therefore the emitted text) stay identical.

// Same skip as the `while (... std::isspace(...)) ++cursor` loops of the
// original lowering passes.
std::size_t skip_space(const std::string &text, std::size_t cursor) {
    while (cursor < text.size() && std::isspace(static_cast<unsigned char>(text[cursor]))) ++cursor;
    return cursor;
}

// Parses the run of decimal digits at `cursor` exactly like the original passes:
// strtoul() over the digit substring, truncated to uint32_t (which also
// reproduces the overflow behaviour for absurdly long indices).  Leaves `value`
// untouched when no digit is present; the caller detects that by comparing the
// returned offset with `cursor`.
std::size_t parse_decimal_index(const std::string &text, std::size_t cursor, std::uint32_t &value) {
    const std::size_t begin = cursor;
    while (cursor < text.size() && std::isdigit(static_cast<unsigned char>(text[cursor]))) ++cursor;
    if (cursor != begin) {
        value = static_cast<std::uint32_t>(
            std::strtoul(text.substr(begin, cursor - begin).c_str(), nullptr, 10));
    }
    return cursor;
}

// Offset of the ')' closing the parenthesised expression that starts at
// `expression_begin` (the byte right after the opening '('), or npos when it is
// unbalanced.  Mirrors the original scan: nested parentheses are counted while
// string and character literals (including backslash escapes) are ignored.
std::size_t find_expression_close(const std::string &text, std::size_t expression_begin) {
    int depth = 1;
    bool in_string = false;
    bool in_char = false;
    bool escaped = false;
    for (std::size_t cursor = expression_begin; cursor < text.size(); ++cursor) {
        const char ch = text[cursor];
        if (escaped) { escaped = false; continue; }
        if ((in_string || in_char) && ch == '\\') { escaped = true; continue; }
        if (!in_char && ch == '"') { in_string = !in_string; continue; }
        if (!in_string && ch == '\'') { in_char = !in_char; continue; }
        if (in_string || in_char) continue;
        if (ch == '(') ++depth;
        else if (ch == ')' && --depth == 0) return cursor;
    }
    return std::string::npos;
}

// The generated corpus uses architectural register numbers known
// at code-generation time.  Keeping those writes behind AllegrexContext::set_gpr()
// leaves a call/branch-shaped abstraction at more than half a million static
// sites.  MSVC cannot reliably inline a tiny helper into the enormous AOT unit
// functions even under LTCG, so lower constant writes in the emitted source:
//   ctx.set_gpr(8, expr) -> ctx.gpr[8] = (expr)
//   ctx.set_gpr(0, expr) -> (void)(expr)
// The second form preserves source/memory evaluation (including any guest
// fault/side effect) while discarding only the architectural write to $zero.
// This pass is deliberately limited to --auto output; manual fixtures retain the
// readable helper form used by their source-level tests.
//
// Implementation note: rebuilding the unit in one forward pass replaces the
// previous std::string::replace() loop, which memmoved the rest of the ~220 KB
// unit once per set_gpr() call (O(n * k) bytes copied).  The emitted bytes are
// unchanged because:
//   * replace() resumed the search immediately after the inserted replacement,
//     so already-emitted text was never revisited; appending to `lowered` and
//     continuing right after `close` has that property by construction.
//   * "ctx.set_gpr(" cannot overlap itself (it contains no second 'c'), so the
//     `search += needle.size()` retry step of the old loop can never skip a
//     match that a one-byte retry would have found.
//   * rejected sites (no digits, no comma, unbalanced parentheses, or an
//     out-of-range index) are kept verbatim and scanning resumes at exactly the
//     offset the old loop used (`close + 1` for the defensive index >= 32 path,
//     `search + needle.size()` for the parse failures).
std::string lower_constant_gpr_writes(std::string text) {
    constexpr std::string_view needle = "ctx.set_gpr(";
    std::string lowered;
    // For index < 32 the rewrite is never longer than the call it replaces
    // (`ctx.set_gpr(8, e)` -> `ctx.gpr[8] = (e)`), and the $zero form shrinks,
    // so one reserve is enough.
    lowered.reserve(text.size());
    std::size_t copied = 0u;  // first byte of `text` not appended yet
    std::size_t search = 0u;
    while ((search = text.find(needle, search)) != std::string::npos) {
        std::uint32_t index = 0u;
        const std::size_t index_begin = skip_space(text, search + needle.size());
        std::size_t cursor = parse_decimal_index(text, index_begin, index);
        if (cursor == index_begin) { search += needle.size(); continue; }
        cursor = skip_space(text, cursor);
        if (cursor >= text.size() || text[cursor] != ',') { search += needle.size(); continue; }
        const std::size_t expression_begin = cursor + 1u;
        const std::size_t close = find_expression_close(text, expression_begin);
        if (close == std::string::npos) { search += needle.size(); continue; }
        if (index >= 32u) {
            // Defensive fallback.  Automatic Allegrex decoding should never emit
            // an out-of-range architectural GPR, but preserve validation if it does.
            search = close + 1u;
            continue;
        }

        std::size_t first = expression_begin;
        std::size_t last = close;
        while (first < last && std::isspace(static_cast<unsigned char>(text[first]))) ++first;
        while (last > first && std::isspace(static_cast<unsigned char>(text[last - 1u]))) --last;
        lowered.append(text, copied, search - copied);
        if (index == 0u) {
            lowered += "(void)(";
        } else {
            lowered += "ctx.gpr[";
            lowered += std::to_string(index);
            lowered += "] = (";
        }
        lowered.append(text, first, last - first);
        lowered += ')';
        copied = close + 1u;
        search = copied;
    }
    lowered.append(text, copied, text.size() - copied);
    return lowered;
}

std::string lower_aot_memory_accesses(std::string text) {
    // the outer generated-unit wrapper creates one AotFastView and
    // compile-time direct chains pass it by reference across unit boundaries.
    // Lower ordinary aligned byte/half/word accesses to that shared view.
    static const std::regex access_pattern(
        R"(rt\.memory\(\)\.aot_(load|store)(8|16|32)\()" );
    return std::regex_replace(text, access_pattern, "aot_mem.aot_$1$2(");
}

// First stage: ctx.fpr_bits(N) reads.  Replaces the previous
// regex_replace() for R"(ctx\.fpr_bits\(([0-9]+)\))" with a manual left-to-right
// scan.  std::regex_replace rewrote matches in order and resumed right after each
// one; this pass does the same.  The literal needle cannot overlap itself (no
// second 'c'), so retrying at `search + needle.size()` after a rejected candidate
// finds the same next match the regex engine would find by retrying one byte
// later.  Indices >= 32 are copied verbatim, as before.
std::string lower_constant_fpr_bits_reads(std::string text) {
    constexpr std::string_view needle = "ctx.fpr_bits(";
    std::string lowered;
    // Every rewrite grows by 24+ bytes, so reserve some headroom up front.
    lowered.reserve(text.size() + text.size() / 4u);
    std::size_t copied = 0u;
    std::size_t search = 0u;
    while ((search = text.find(needle, search)) != std::string::npos) {
        std::uint32_t index = 0u;
        const std::size_t index_begin = search + needle.size();
        const std::size_t cursor = parse_decimal_index(text, index_begin, index);
        if (cursor == index_begin || cursor >= text.size() || text[cursor] != ')' || index >= 32u) {
            search += needle.size();
            continue;
        }
        lowered.append(text, copied, search - copied);
        lowered += "std::bit_cast<std::uint32_t>(ctx.fpr[";
        lowered += std::to_string(index);
        lowered += "])";
        copied = cursor + 1u;
        search = copied;
    }
    lowered.append(text, copied, text.size() - copied);
    return lowered;
}

// Second stage: ctx.set_fpr_bits(N, expr) writes.  Same single-forward-pass
// equivalence argument as lower_constant_gpr_writes(); the accepted site is
// rebuilt as `ctx.fpr[N] = std::bit_cast<float>(expr)`.
std::string lower_constant_fpr_bits_writes(std::string text) {
    constexpr std::string_view needle = "ctx.set_fpr_bits(";
    std::string lowered;
    // "ctx.fpr[N] = std::bit_cast<float>(expr)" is longer than the call form.
    lowered.reserve(text.size() + text.size() / 4u);
    std::size_t copied = 0u;
    std::size_t search = 0u;
    while ((search = text.find(needle, search)) != std::string::npos) {
        std::uint32_t index = 0u;
        const std::size_t index_begin = skip_space(text, search + needle.size());
        std::size_t cursor = parse_decimal_index(text, index_begin, index);
        if (cursor == index_begin) { search += needle.size(); continue; }
        cursor = skip_space(text, cursor);
        if (index >= 32u || cursor >= text.size() || text[cursor] != ',') {
            search += needle.size();
            continue;
        }
        const std::size_t expression_begin = cursor + 1u;
        const std::size_t close = find_expression_close(text, expression_begin);
        if (close == std::string::npos) { search += needle.size(); continue; }
        std::size_t first = expression_begin;
        std::size_t last = close;
        while (first < last && std::isspace(static_cast<unsigned char>(text[first]))) ++first;
        while (last > first && std::isspace(static_cast<unsigned char>(text[last - 1u]))) --last;
        lowered.append(text, copied, search - copied);
        lowered += "ctx.fpr[";
        lowered += std::to_string(index);
        lowered += "] = std::bit_cast<float>(";
        lowered.append(text, first, last - first);
        lowered += ')';
        copied = close + 1u;
        search = copied;
    }
    lowered.append(text, copied, text.size() - copied);
    return lowered;
}

std::string lower_constant_fpr_accesses(std::string text) {
    // All Allegrex FPR operands emitted by the decoder are architectural
    // constants in [0,31]. Avoid helper calls/bounds branches in enormous AOT
    // functions so MSVC can keep float lanes in registers across basic blocks.
    // Reads must be lowered before writes: an emitted expression can contain a
    // read nested inside a set_fpr_bits() call, and the original pipeline
    // rewrote that inner read first.
    return lower_constant_fpr_bits_writes(lower_constant_fpr_bits_reads(std::move(text)));
}

// VFPU operands in automatic AOT are encoded literals. Convert the
// generic lane/prefix helpers into compile-time templates so row/column mapping,
// scalar-vs-control selection and 1..4-lane loops disappear before MSVC sees the
// giant translation units. Dynamic-size matrix helpers remain untouched.
//
// The passes stay std::regex based: several patterns cut their last argument with
// greedy character classes ([^,\n]+ / [^;\n]+) and can match nested calls
// (set_vfpu_scalar_bits(...) wrapping vfpu_scalar_bits(...)), so a hand written
// scanner would have to reproduce the engine's backtracking *and* the sequential
// per-pattern pass order.  They are already linear passes, unlike the quadratic
// replace() loops removed above, so the risk is not worth it.  What is worth it:
// every pattern starts with the literal callee name, which is a necessary
// condition for a match, so a memchr-speed find() lets a whole pass be skipped
// for units that never emit that helper.  The result is byte-identical to the
// unconditional regex_replace() chain.
std::string lower_constant_vfpu_accesses(std::string text) {
    static const std::regex read_prefix(
        R"(ctx\.read_vfpu_vector_with_source_prefix\(([A-Za-z0-9_]+), ([0-9]+)u, ([1-4])u, ([01])u\);)" );
    static const std::regex read_plain(
        R"(ctx\.read_vfpu_vector\(([A-Za-z0-9_]+), ([0-9]+)u, ([1-4])u\);)" );
    static const std::regex write_prefix(
        R"(ctx\.write_vfpu_vector_with_destination_prefix\(([A-Za-z0-9_]+), ([0-9]+)u, ([1-4])u\);)" );
    static const std::regex write_plain(
        R"(ctx\.write_vfpu_vector\(([A-Za-z0-9_]+), ([0-9]+)u, ([1-4])u\);)" );
    static const std::regex source_prefix_plain(
        R"(ctx\.apply_vfpu_source_prefix\(([A-Za-z0-9_]+), ([1-4])u, ([01])u\);)" );
    static const std::regex fpu_to_word(
        R"(ctx\.fpu_float_to_word\(([^,\n]+), ([0-3])u\))" );
    static const std::regex vcmp(
        R"(ctx\.execute_vfpu_vcmp\(([0-9]+)u, ([0-9]+)u, ([1-4])u, ([0-9]+)u\);)" );
    static const std::regex vcmov(
        R"(ctx\.execute_vfpu_vcmov\(([0-9]+)u, ([0-9]+)u, ([1-4])u, ([0-7])u, (true|false)\);)" );
    static const std::regex vdot(
        R"(ctx\.execute_vfpu_vdot\(([0-9]+)u, ([0-9]+)u, ([0-9]+)u, ([1-4])u\);)" );
    static const std::regex vscl(
        R"(ctx\.execute_vfpu_vscl\(([0-9]+)u, ([0-9]+)u, ([0-9]+)u, ([1-4])u\);)" );
    static const std::regex scalar_read(R"(ctx\.vfpu_scalar_bits\(([0-9]+)u\))");
    // set_vfpu_scalar_bits second arguments in generated code stay on one line.
    static const std::regex scalar_write(
        R"(ctx\.set_vfpu_scalar_bits\(([0-9]+)u, ([^;\n]+)\);)" );

    const auto apply = [&text](std::string_view callee_prefix, const std::regex &pattern,
                               const char *replacement) {
        if (text.find(callee_prefix) != std::string::npos)
            text = std::regex_replace(text, pattern, replacement);
    };
    apply("ctx.read_vfpu_vector_with_source_prefix(", read_prefix,
          "ctx.read_vfpu_vector_with_source_prefix_ct<$2u, $3u, $4u>($1);");
    apply("ctx.read_vfpu_vector(", read_plain, "ctx.read_vfpu_vector_ct<$2u, $3u>($1);");
    apply("ctx.write_vfpu_vector_with_destination_prefix(", write_prefix,
          "ctx.write_vfpu_vector_with_destination_prefix_ct<$2u, $3u>($1);");
    apply("ctx.write_vfpu_vector(", write_plain, "ctx.write_vfpu_vector_ct<$2u, $3u>($1);");
    apply("ctx.apply_vfpu_source_prefix(", source_prefix_plain,
          "ctx.apply_vfpu_source_prefix_ct<$2u, $3u>($1);");
    apply("ctx.fpu_float_to_word(", fpu_to_word, "ctx.fpu_float_to_word_ct<$2u>($1)");
    apply("ctx.execute_vfpu_vcmp(", vcmp, "ctx.execute_vfpu_vcmp_ct<$1u, $2u, $3u, $4u>();");
    apply("ctx.execute_vfpu_vcmov(", vcmov,
          "ctx.execute_vfpu_vcmov_ct<$1u, $2u, $3u, $4u, $5>();");
    apply("ctx.execute_vfpu_vdot(", vdot, "ctx.execute_vfpu_vdot_ct<$1u, $2u, $3u, $4u>();");
    apply("ctx.execute_vfpu_vscl(", vscl, "ctx.execute_vfpu_vscl_ct<$1u, $2u, $3u, $4u>();");
    apply("ctx.vfpu_scalar_bits(", scalar_read, "ctx.vfpu_scalar_bits_ct<$1u>()");
    apply("ctx.set_vfpu_scalar_bits(", scalar_write, "ctx.set_vfpu_scalar_bits_ct<$1u>($2);");
    return text;
}

bool write_text_if_changed(const std::filesystem::path &path, const std::string &text) {
    if (std::ifstream existing(path, std::ios::binary); existing) {
        const std::string old((std::istreambuf_iterator<char>(existing)), std::istreambuf_iterator<char>());
        if (old == text) return false;
    }
    const auto temporary = path.string() + ".tmp";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out) throw psprecomp::Error("Cannot create generated file: " + path.string());
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    }
    std::filesystem::rename(temporary, path);
    return true;
}

std::vector<std::uint32_t> read_seed_csv(const std::filesystem::path &path) {
    std::vector<std::uint32_t> seeds;
    std::ifstream in(path);
    if (!in) return seeds;
    std::string line;
    while (std::getline(in, line)) {
        std::size_t start = 0;
        while (start < line.size()) {
            const std::size_t comma = line.find_first_of(",; \t", start);
            std::string token = line.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
            start = comma == std::string::npos ? line.size() : comma + 1;
            if (token.empty()) continue;
            char *end = nullptr;
            const unsigned long value = std::strtoul(token.c_str(), &end, 0);
            if (end != token.c_str() && *end == '\0' && value <= 0xFFFFFFFFul &&
                value >= 0x08800000ul) {
                seeds.push_back(static_cast<std::uint32_t>(value));
                break;
            }
        }
    }
    return seeds;
}

// Particion por semillas: `span_argument` se acepta por compatibilidad con los
// scripts existentes (`--auto ... <base> <span>`) pero ya no define la unidad;
// cada unidad es una funcion guest y su span sale de sus propias instrucciones.
// Una unidad de la particion por semillas.
struct AotUnit {
    std::uint32_t address{};
    std::uint32_t span{};
    std::set<std::uint32_t> instructions;
    std::set<std::uint32_t> entries;
};

// Reproduce el recorrido de emit_function_source sobre una unidad: desde cada
// entrada avanza de 4 en 4 mientras la instruccion pertenezca a la unidad y no
// sea otra entrada; un salto/rama emite su slot de retardo y corta el bloque, y
// una instruccion aun no bajada (VFPU/Syscall/Unsupported) tambien lo corta si
// `stop_on_unlowered`. Lo usa el chequeo de cobertura del emisor.
void walk_unit_instructions(const AotUnit &unit, const psprecomp::GuestMemory &memory,
                            bool stop_on_unlowered, std::set<std::uint32_t> &out,
                            std::size_t *inline_delay_slots = nullptr) {
    out.clear();
    for (const auto entry : unit.entries) {
        std::uint32_t pc = entry;
        while (unit.instructions.contains(pc)) {
            if (pc != entry && unit.entries.contains(pc)) break;
            if (!out.insert(pc).second) break;
            const auto decoded = psprecomp::decode_allegrex(memory.load32(pc));
            if (decoded.has_delay_slot()) {
                if (inline_delay_slots != nullptr && !unit.instructions.contains(pc + 4u))
                    ++*inline_delay_slots;
                break;
            }
            if (stop_on_unlowered &&
                (decoded.kind == psprecomp::OpcodeKind::Syscall ||
                 decoded.kind == psprecomp::OpcodeKind::Vfpu ||
                 decoded.kind == psprecomp::OpcodeKind::Unsupported))
                break;
            pc += 4u;
        }
    }
}

int generate_auto(const std::filesystem::path &elf_path,
                  const std::filesystem::path &output_dir,
                  std::uint32_t load_base,
                  std::uint32_t span_argument,
                  const std::filesystem::path &seeds_path = {},
                  int parts_argument = 0,
                  std::size_t part_bytes_target = 3u * 1024u * 1024u,
                  std::string symbol_slug = {}) {
    const auto elf = psprecomp::Elf32Image::from_file(elf_path);
    psprecomp::GuestMemory memory;
    (void)elf.load_and_relocate(memory, load_base);
    std::vector<psprecomp::PspImport> imports;
    if (const auto module = elf.find_module_info(memory, load_base)) imports = elf.scan_imports(memory, *module);
    std::set<std::uint32_t> import_stubs;
    for (const auto &import : imports) import_stubs.insert(import.stub_address);
    // --auto solo usa semillas y etiquetas: el recorrido global por lista de
    // trabajo es O(n) y no reanaliza el programa por cada semilla.
    const auto extra_seeds = seeds_path.empty() ? std::vector<std::uint32_t>{}
                                                : read_seed_csv(seeds_path);
    const auto program = psprecomp::analyze_program_linear(elf, memory, load_base, extra_seeds);
    if (program.executable_ranges.empty()) throw psprecomp::Error("ELF has no executable ranges");

    std::filesystem::create_directories(output_dir);

    // ------------------------------------------------------------------
    // Particion lineal por semillas: una unidad AOT = una funcion guest.
    //
    // analyze_program_linear recorre el programa entero desde program.seeds y
    // cubre exactamente covered_labels desde ellas, asi que [seed_i,
    // seed_{i+1}) es una frontera valida: cada semilla abre funcion y ninguna
    // instruccion cubierta cae en dos unidades. El primer tramo de un rango
    // ejecutable con codigo antes de su primera semilla (destinos de salto por
    // debajo de todas las semillas del rango) abre tambien unidad, y el span de
    // cada unidad se recorta a su ultimo byte de codigo cubierto: no se reclama
    // ni un byte de datos para el mapa de paginas del runtime.
    //
    // Objetivo: unidades de segundos con -O1 (el bucket fijo de 8 KB/128 KB daba
    // decenas de miles de lineas por unidad) y granularidad para modear o
    // recompilar una funcion sin tocar el resto del corpus.
    std::vector<std::uint32_t> unit_starts;
    for (const auto &range : program.executable_ranges) {
        const auto first_covered = program.covered_labels.lower_bound(range.start);
        if (first_covered == program.covered_labels.end() || *first_covered >= range.end) continue;
        unit_starts.push_back(*first_covered);
        for (auto it = program.seeds.lower_bound(*first_covered);
             it != program.seeds.end() && it->first < range.end; ++it) {
            if (it->first <= unit_starts.back()) continue;
            if (!program.covered_labels.contains(it->first)) continue;
            unit_starts.push_back(it->first);
        }
    }
    if (unit_starts.empty()) throw psprecomp::Error("AOT analysis covered no instruction");
    std::sort(unit_starts.begin(), unit_starts.end());

    // Reparte covered_labels en [start_i, start_{i+1}). Dos punteros porque
    // covered_labels es un std::set ordenado y unit_starts tambien.
    std::vector<AotUnit> units(unit_starts.size());
    for (std::size_t index = 0u; index < unit_starts.size(); ++index)
        units[index].address = unit_starts[index];
    std::size_t unit_cursor = 0u;
    for (const auto pc : program.covered_labels) {
        while (unit_cursor + 1u < unit_starts.size() && unit_starts[unit_cursor + 1u] <= pc)
            ++unit_cursor;
        if (pc < unit_starts[unit_cursor]) continue;
        units[unit_cursor].instructions.insert(pc);
    }

    // Una semilla puede caer en una direccion ya cubierta por otra unidad o no
    // estar cubierta: esa unidad no aporta codigo y se descarta. Descartarla no
    // mueve ningun span porque cada span se calcula con su ultimo PC cubierto.
    std::vector<AotUnit> kept_units;
    kept_units.reserve(units.size());
    for (auto &unit : units) {
        if (unit.instructions.empty()) continue;
        const std::uint32_t last = *unit.instructions.rbegin();
        unit.span = (last + 4u) - unit.address;
        kept_units.push_back(std::move(unit));
    }
    units = std::move(kept_units);
    unit_starts.clear();
    unit_starts.reserve(units.size());
    for (const auto &unit : units) unit_starts.push_back(unit.address);

    // Entradas: semillas y entradas de bloque del analisis. Con particion por
    // semillas basta con las que caen dentro de cada unidad; la garantia de que
    // cubren todas sus instrucciones la comprueba el chequeo de cobertura.
    std::set<std::uint32_t> global_entries = program.covered_entry_labels;
    for (const auto &[seed, source] : program.seeds) {
        (void)source;
        if (program.covered_labels.contains(seed)) global_entries.insert(seed);
    }
    std::size_t dropped_entries = 0u;
    for (const auto entry : global_entries) {
        auto it = std::upper_bound(unit_starts.begin(), unit_starts.end(), entry);
        if (it == unit_starts.begin()) { ++dropped_entries; continue; }
        const auto index = static_cast<std::size_t>(it - unit_starts.begin()) - 1u;
        if (units[index].instructions.contains(entry)) units[index].entries.insert(entry);
        else ++dropped_entries;
    }

    // Tope opcional de unidad (--span, compatibilidad con los scripts): una
    // funcion mayor que el tope se parte en trozos de como maximo `span_argument`
    // bytes, cortando en una entrada de bloque existente o, si no la hay cerca,
    // en la primera instruccion fuera del tope (que pasa a ser entrada del trozo
    // siguiente). Sin tope (span 0) cada unidad es exactamente [seed_i,
    // seed_{i+1}). El troceado no cambia el codigo emitido, solo el reparto.
    std::size_t split_seed_units = 0u;
    if (span_argument != 0u) {
        std::vector<AotUnit> capped_units;
        capped_units.reserve(units.size());
        for (auto &unit : units) {
            std::vector<std::uint32_t> pcs(unit.instructions.begin(), unit.instructions.end());
            if (pcs.back() + 4u - pcs.front() <= span_argument) {
                capped_units.push_back(std::move(unit));
                continue;
            }
            ++split_seed_units;
            std::size_t first = 0u;
            while (first < pcs.size()) {
                const std::uint32_t chunk_start = pcs[first];
                std::size_t cut = first + 1u;
                while (cut < pcs.size() && pcs[cut] - chunk_start < span_argument) ++cut;
                if (cut < pcs.size()) {
                    std::size_t at_entry = cut;
                    while (at_entry < pcs.size() && !unit.entries.contains(pcs[at_entry])) ++at_entry;
                    // Tolerancia de medio tope para cortar en una entrada real y
                    // no inventar una: acota el trozo a 1,5x el tope.
                    if (at_entry < pcs.size() &&
                        pcs[at_entry] - chunk_start <=
                            static_cast<std::uint64_t>(span_argument) * 3u / 2u)
                        cut = at_entry;
                }
                AotUnit chunk;
                chunk.address = chunk_start;
                for (std::size_t index = first; index < cut; ++index) {
                    chunk.instructions.insert(pcs[index]);
                    if (unit.entries.contains(pcs[index])) chunk.entries.insert(pcs[index]);
                }
                // El trozo anterior cede el control con ctx.pc = chunk_start.
                chunk.entries.insert(chunk_start);
                chunk.span = pcs[cut - 1u] + 4u - chunk_start;
                capped_units.push_back(std::move(chunk));
                first = cut;
            }
        }
        units = std::move(capped_units);
        unit_starts.clear();
        unit_starts.reserve(units.size());
        for (const auto &unit : units) unit_starts.push_back(unit.address);
    }

    // Cobertura: union == covered_labels, sin duplicados ni unidades vacias, y
    // cada instruccion alcanzable desde las entradas de su unidad con la misma
    // condicion de parada que emit_function_source (los slots de retardo se
    // emiten en linea y no estan en covered_labels).
    //
    // `coverage_truncated` separa las instrucciones que el emisor pierde porque
    // una instruccion aun no bajada (VFPU/Syscall/Unsupported) corta el bloque:
    // es una limitacion previa del emisor, identica con el bucket fijo de 8 KB,
    // no un fallo de la particion. `coverage_unreachable` es el error real de
    // agrupamiento y debe ser 0.
    std::size_t coverage_duplicate = 0u;
    std::size_t coverage_unreachable = 0u;
    std::size_t coverage_truncated = 0u;
    std::size_t coverage_missing = 0u;
    std::size_t coverage_delay_slots = 0u;
    std::uint64_t max_unit_instructions = 0u;
    std::uint32_t max_unit_span = 0u;
    {
        std::set<std::uint32_t> seen;
        std::set<std::uint32_t> walked;
        std::set<std::uint32_t> relaxed;
        for (const auto &unit : units) {
            max_unit_instructions = std::max<std::uint64_t>(max_unit_instructions,
                                                           unit.instructions.size());
            max_unit_span = std::max(max_unit_span, unit.span);
            for (const auto pc : unit.instructions)
                if (!seen.insert(pc).second) ++coverage_duplicate;
            walk_unit_instructions(unit, memory, true, walked, &coverage_delay_slots);
            walk_unit_instructions(unit, memory, false, relaxed);
            for (const auto pc : unit.instructions) {
                if (walked.contains(pc)) continue;
                if (relaxed.contains(pc)) ++coverage_truncated;
                else ++coverage_unreachable;
            }
        }
        for (const auto pc : program.covered_labels)
            if (!seen.contains(pc)) ++coverage_missing;
    }
    if (coverage_unreachable != 0u) {
        // Diagnóstico: primeras instrucciones cubiertas que el emisor no
        // alcanzaría desde las entradas de su unidad por agrupamiento (no por
        // una instruccion sin bajar).
        std::ostringstream dump;
        std::size_t printed = 0u;
        for (const auto &unit : units) {
            std::set<std::uint32_t> walked;
            std::set<std::uint32_t> relaxed;
            walk_unit_instructions(unit, memory, true, walked);
            walk_unit_instructions(unit, memory, false, relaxed);
            for (const auto pc : unit.instructions) {
                if (walked.contains(pc) || relaxed.contains(pc) || printed >= 64u) continue;
                dump << "unreachable pc=" << psprecomp::hex32(pc)
                     << " unit_start=" << psprecomp::hex32(unit.address)
                     << " entries=" << unit.entries.size()
                     << " unit_instructions=" << unit.instructions.size() << "\n";
                ++printed;
            }
            if (printed >= 64u) break;
        }
        write_text_if_changed(output_dir / "coverage_unreachable.txt", dump.str());
    }

    // assign the same compact entry ids used by each unit's dense
    // dispatcher globally before emission. Fixed cross-unit edges can pass the
    // destination id directly and skip the target unit's PC->entry table lookup.
    std::map<std::uint32_t, std::uint16_t> direct_entry_ids;
    for (const auto &unit : units) {
        std::uint16_t id = 1u;
        for (const auto label : unit.entries) direct_entry_ids[label] = id++;
    }

    // ------------------------------------------------------------------
    // Emision por partes: cada unidad sigue siendo una funcion C++ propia
    // (psp_func_<addr>) con su cuerpo de entrada densa (psp_body_<addr>), pero
    // muchas unidades comparten un unico .cpp.  El coste fijo de cabecera y de
    // arranque del compilador se paga una vez por parte en lugar de una vez por
    // funcion.  El cuerpo de cada unidad se escribe primero en un fichero de
    // staging para poder empaquetar por tamano sin retener todo el corpus en
    // memoria (en Termux el corpus ronda las decenas de MB).
    struct EmittedUnit {
        std::size_t index{};
        std::uint32_t address{};
        std::uint32_t span{};
        std::size_t body_bytes{};
        std::size_t part{};
        std::filesystem::path staged_path;
        std::set<std::uint32_t> referenced_units;
        std::vector<std::uint32_t> entries;
        std::string function_name;
        std::string entry_name;
    };
    const auto staging_dir = output_dir / ".aot_staging";
    std::filesystem::remove_all(staging_dir);
    std::filesystem::create_directories(staging_dir);

    std::vector<EmittedUnit> emitted_units;
    emitted_units.reserve(units.size());
    std::size_t total_body_bytes = 0u;
    std::size_t registered_entries = 0u;
    for (std::size_t index = 0u; index < units.size(); ++index) {
        const auto &unit = units[index];
        if (index == 0u || (index + 1u) % 50u == 0u || index + 1u == units.size()) {
            std::cerr << "[auto] unidad " << (index + 1u) << "/" << units.size() << std::endl;
        }

        EmittedUnit emitted;
        emitted.index = index;
        emitted.address = unit.address;
        emitted.span = unit.span;
        emitted.function_name = generated_unit_cpp_name(symbol_slug, unit.address);
        emitted.entry_name = generated_unit_cpp_entry_name(symbol_slug, unit.address);
        emitted.entries.assign(unit.entries.begin(), unit.entries.end());

        const GeneratedFunctionInput generated_unit{
            emitted.function_name,
            unit.address,
            unit.instructions,
            unit.entries,
            &direct_entry_ids,
            &import_stubs,
            &unit_starts,
            &program.covered_labels,
            &emitted.referenced_units,
            &symbol_slug,
        };

        // The register-cache lowering passes (per-basic-block GPR/FPR caches and
        // the cross-unit hot-register cache) are deliberately absent.  They kept
        // large numbers of guest registers live in C++ locals and in a second
        // long-lived object alongside AllegrexContext; inside the ~10,000-line
        // single functions emitted here, that drove MSVC's optimizer past the
        // point where it converges.  Affected units never finished compiling and
        // each grew past 2 GB, exhausting system memory during a normal build.
        // This pipeline matches the last configuration observed booting on
        // hardware.
        const std::string unit_body = lower_constant_vfpu_accesses(
                lower_aot_memory_accesses(
                    lower_constant_fpr_accesses(
                        lower_constant_gpr_writes(emit_function_source(
                            generated_unit, memory, emitted.function_name,
                            emitted.entry_name)))));

        std::ostringstream staged_name;
        staged_name << "u_" << std::setfill('0') << std::setw(6) << index << ".inc";
        emitted.staged_path = staging_dir / staged_name.str();
        {
            std::ofstream staged(emitted.staged_path, std::ios::binary | std::ios::trunc);
            if (!staged) throw psprecomp::Error("Cannot create staging file: " +
                                                emitted.staged_path.string());
            staged.write(unit_body.data(), static_cast<std::streamsize>(unit_body.size()));
            if (!staged) throw psprecomp::Error("Cannot write staging file: " +
                                                emitted.staged_path.string());
        }
        emitted.body_bytes = unit_body.size();
        total_body_bytes += emitted.body_bytes;
        registered_entries += emitted.entries.size();
        emitted_units.push_back(std::move(emitted));
#if defined(__ANDROID__)
        // El corpus se emite unidad a unidad; purgar aqui evita que el
        // asignador retenga el texto temporal de cada unidad.
        if (mallopt != nullptr) mallopt(M_PURGE_ALL, 0);
#endif
    }

    // Reparto por tamano: contiguo en orden de direccion para que una parte
    // cubra una ventana de texto coherente.  --parts N reparte por bytes
    // acumulados (partes equilibradas sin partir unidades); --part-bytes B fija
    // el tamano objetivo y deriva el numero de partes.
    std::size_t part_count = 1u;
    if (parts_argument != 0u) {
        part_count = static_cast<std::size_t>(parts_argument);
    } else if (part_bytes_target == 0u) {
        part_count = emitted_units.size();
    } else {
        part_count = static_cast<std::size_t>(
            (total_body_bytes + part_bytes_target - 1u) / part_bytes_target);
    }
    part_count = std::max<std::size_t>(1u, std::min(part_count, emitted_units.size()));
    {
        const std::uint64_t total = std::max<std::uint64_t>(1u, total_body_bytes);
        std::uint64_t cumulative = 0u;
        for (auto &emitted : emitted_units) {
            const std::uint64_t slot = (cumulative * part_count) / total;
            emitted.part = static_cast<std::size_t>(
                std::min<std::uint64_t>(slot, part_count - 1u));
            cumulative += emitted.body_bytes;
        }
    }

    struct PartInfo {
        std::size_t units{};
        std::size_t bytes{};
        std::size_t file_bytes{};
        std::uint32_t first_address{0xFFFFFFFFu};
        std::uint32_t last_address{};
    };
    std::vector<PartInfo> part_info(part_count);
    for (const auto &emitted : emitted_units) {
        PartInfo &part = part_info[emitted.part];
        ++part.units;
        part.bytes += emitted.body_bytes;
        part.first_address = std::min(part.first_address, emitted.address);
        part.last_address = std::max(part.last_address, emitted.address + emitted.span);
    }

    std::set<std::filesystem::path> expected_cpp;
    std::size_t rewritten_parts = 0u;
    for (std::size_t part_index = 0u; part_index < part_count; ++part_index) {
        std::ostringstream out;
        out << "// Generado por psp_recomp --auto. Parte " << part_index << " de "
            << part_count << ": unidades con direccion base propia dentro de un\n"
            << "// unico .cpp. Cada psp_func_<addr> es la entrada despachable y\n"
            << "// psp_body_<addr> su cuerpo de despacho denso; el registro de la\n"
            << "// parte queda en register_generated_part_"
            << (symbol_slug.empty() ? "" : symbol_slug + "_")
            << std::setfill('0') << std::setw(4) << part_index << ".\n";
        out << "#define PSPRECOMP_AOT_GENERATED 1\n"
            << "#include \"psprecomp/runtime.hpp\"\n"
            << "#include <bit>\n#include <cmath>\n#include <cstdint>\n#include <limits>\n\n"
            << "namespace psprecomp {\n";

        // Each part declares every unit it chains to, including units emitted
        // later in the same file.  The full generated_units.hpp (one
        // declaration per unit) would add megabytes and seconds per part.
        std::set<std::uint32_t> declared;
        for (const auto &emitted : emitted_units) {
            if (emitted.part != part_index) continue;
            for (const auto target : emitted.referenced_units) {
                if (target >= emitted_units.size() || !declared.insert(target).second)
                    continue;
                out << "void " << emitted_units[target].function_name
                    << "(Runtime &, AllegrexContext &);\n";
                out << "void " << emitted_units[target].entry_name
                    << "(Runtime &, AllegrexContext &, std::uint16_t, GuestMemory::AotFastView &);\n";
            }
        }

        for (const auto &emitted : emitted_units) {
            if (emitted.part != part_index) continue;
            std::ifstream staged(emitted.staged_path, std::ios::binary);
            if (!staged) throw psprecomp::Error("Cannot read staging file: " +
                                                emitted.staged_path.string());
            out << staged.rdbuf();
            if (!staged.good() && !staged.eof())
                throw psprecomp::Error("Cannot read staging file: " +
                                       emitted.staged_path.string());
            out << '\n';
        }

        out << "void " << generated_part_register_name(symbol_slug, part_index)
            << "(Runtime &runtime) {\n";
        for (const auto &emitted : emitted_units) {
            if (emitted.part != part_index) continue;
            out << "    runtime.register_generated_unit(" << emitted.index << "u, "
                << psprecomp::hex32(emitted.address) << "u, " << emitted.span << "u, &"
                << emitted.function_name << ", &" << emitted.entry_name << ");\n";
            for (const auto label : emitted.entries) {
                out << "    runtime.register_function(" << psprecomp::hex32(label)
                    << "u, &" << emitted.function_name << ", \""
                    << emitted.function_name << "\");\n";
            }
            out << '\n';
        }
        out << "}\n} // namespace psprecomp\n";

        const auto path = output_dir / generated_part_file_name(part_index);
        expected_cpp.insert(path.filename());
        rewritten_parts += write_text_if_changed(path, out.str()) ? 1u : 0u;
        part_info[part_index].file_bytes =
            static_cast<std::size_t>(std::filesystem::file_size(path));
    }

    // El registro global queda diminuto: solo declara y llama al registro de
    // cada parte, en orden ascendente de direccion. Los wrappers de imports se
    // siguen emitiendo aqui (un solo punto, como antes).
    const auto registry_path = output_dir / "generated_registry.cpp";
    expected_cpp.insert(registry_path.filename());
    std::ostringstream registry;
    registry << "#define PSPRECOMP_AOT_GENERATED 1\n"
             << "#include \"psprecomp/runtime.hpp\"\n#include <cstdint>\n\n"
             << "namespace psprecomp {\n";
    for (std::size_t part_index = 0u; part_index < part_count; ++part_index)
        registry << "void " << generated_part_register_name(symbol_slug, part_index)
                 << "(Runtime &runtime);\n";
    registry << "\n";
    write_import_wrappers(registry, imports);
    registry << "void register_generated_functions(Runtime &runtime) {\n";
    for (std::size_t part_index = 0u; part_index < part_count; ++part_index)
        registry << "    " << generated_part_register_name(symbol_slug, part_index)
                 << "(runtime);\n";
    for (std::size_t i = 0; i < imports.size(); ++i) {
        registry << "    runtime.register_function(" << psprecomp::hex32(imports[i].stub_address)
                 << "u, &import_" << i << ", \"" << cpp_escape(imports[i].library)
                 << "::" << psprecomp::hex32(imports[i].nid) << "\");\n";
    }
    registry << "}\n} // namespace psprecomp\n";
    const bool registry_rewritten = write_text_if_changed(registry_path, registry.str());

    // generated_units.hpp se conserva como documentacion/herramienta, con los
    // mismos simbolos por direccion; ninguna parte lo incluye.
    {
        std::ostringstream units_header;
        units_header << "#pragma once\n\n#include <cstdint>\n"
                     << "#include \"psprecomp/guest_memory.hpp\"\n\nnamespace psprecomp {\n"
                     << "class Runtime;\nstruct AllegrexContext;\n";
        for (const auto &emitted : emitted_units) {
            units_header << "void " << emitted.function_name
                         << "(Runtime &, AllegrexContext &);\n";
            units_header << "void " << emitted.entry_name
                         << "(Runtime &, AllegrexContext &, std::uint16_t, GuestMemory::AotFastView &);\n";
        }
        units_header << "} // namespace psprecomp\n";
        (void)write_text_if_changed(output_dir / "generated_units.hpp", units_header.str());
    }

    // Manifiesto de unidades por direccion para tools/donde.py y para modding.
    {
        std::ostringstream csv;
        csv << "address,span,part,unit_index,file,name\n";
        for (const auto &emitted : emitted_units) {
            csv << psprecomp::hex32(emitted.address) << ',' << emitted.span << ','
                << emitted.part << ',' << emitted.index << ','
                << generated_part_file_name(emitted.part) << ','
                << emitted.function_name << '\n';
        }
        (void)write_text_if_changed(output_dir / "generated_units.csv", csv.str());
    }

    for (const auto &entry : std::filesystem::directory_iterator(output_dir)) {
        if (!entry.is_regular_file() || entry.path().extension() != ".cpp" ||
            !entry.path().filename().string().starts_with("generated_")) continue;
        if (!expected_cpp.contains(entry.path().filename())) std::filesystem::remove(entry.path());
    }
    std::filesystem::remove_all(staging_dir);

    // Validacion: toda semilla cubierta debe abrir unidad. Con la particion
    // lineal por semillas es una invariante estructural; se mide para que un
    // cambio futuro de reparto no la rompa en silencio.
    std::set<std::uint32_t> unit_start_set(unit_starts.begin(), unit_starts.end());
    std::size_t seeds_covered = 0u;
    std::size_t seeds_not_unit_start = 0u;
    for (const auto &[seed, source] : program.seeds) {
        (void)source;
        if (!program.covered_labels.contains(seed)) continue;
        ++seeds_covered;
        if (!unit_start_set.contains(seed)) ++seeds_not_unit_start;
    }

    // Modelo del despacho: mide sobre el corpus real cuantas entradas resuelve
    // el mapa antiguo de una sola unidad por pagina (512 B) frente al indice de
    // dos niveles (lista de inicios por pagina + predecesor que cruza pagina).
    std::size_t dispatch_entries = 0u;
    std::size_t page_map_512_hits = 0u;
    std::size_t two_level_hits = 0u;
    {
        std::unordered_map<std::uint32_t, std::uint32_t> page_owner;
        for (std::size_t index = 0u; index < units.size(); ++index) {
            const auto &unit = units[index];
            const std::uint32_t first_page = unit.address >> 9u;
            const std::uint32_t last_page = (unit.address + unit.span - 1u) >> 9u;
            for (std::uint32_t page = first_page;; ++page) {
                page_owner.emplace(page, static_cast<std::uint32_t>(index));
                if (page == last_page) break;
            }
        }
        for (std::size_t index = 0u; index < units.size(); ++index) {
            for (const auto label : units[index].entries) {
                ++dispatch_entries;
                const auto owner = page_owner.find(label >> 9u);
                if (owner != page_owner.end() && owner->second == index)
                    ++page_map_512_hits;
                const auto predecessor =
                    std::upper_bound(unit_starts.begin(), unit_starts.end(), label);
                if (predecessor != unit_starts.begin() &&
                    static_cast<std::size_t>(predecessor - unit_starts.begin()) - 1u == index)
                    ++two_level_hits;
            }
        }
    }

    std::ostringstream report;
    report << "{\n"
           << "  \"mode\": \"automatic_global_cfg\",\n"
           << "  \"emission\": \"single_copy_basic_blocks\",\n"
           << "  \"partitioning\": \"function_seeds\",\n"
           << "  \"symbol_slug\": \"" << symbol_slug << "\",\n"
           << "  \"discovered_function_seeds\": " << program.seeds.size() << ",\n"
           << "  \"covered_seeds\": " << seeds_covered << ",\n"
           << "  \"seeds_not_unit_start\": " << seeds_not_unit_start << ",\n"
           << "  \"unique_emitted_instructions\": " << program.covered_labels.size() << ",\n"
           << "  \"unique_registered_block_entries\": " << registered_entries << ",\n"
           << "  \"translation_units\": " << units.size() << ",\n"
           << "  \"parts\": " << part_count << ",\n"
           << "  \"part_target_bytes\": " << part_bytes_target << ",\n"
           << "  \"parts_requested\": " << parts_argument << ",\n"
           << "  \"rewritten_parts\": " << rewritten_parts << ",\n"
           << "  \"registry_rewritten\": " << (registry_rewritten ? "true" : "false") << ",\n"
           << "  \"import_wrappers\": " << imports.size() << ",\n"
           << "  \"unit_span_bytes\": 0,\n"
           << "  \"span_argument_bytes\": " << span_argument << ",\n"
           << "  \"split_seed_units\": " << split_seed_units << ",\n"
           << "  \"coverage_missing_instructions\": " << coverage_missing << ",\n"
           << "  \"coverage_duplicate_instructions\": " << coverage_duplicate << ",\n"
           << "  \"coverage_unreachable_instructions\": " << coverage_unreachable << ",\n"
           << "  \"coverage_truncated_instructions\": " << coverage_truncated << ",\n"
           << "  \"coverage_inline_delay_slots\": " << coverage_delay_slots << ",\n"
           << "  \"coverage_exact\": "
           << (coverage_missing == 0u && coverage_duplicate == 0u &&
                       coverage_unreachable == 0u && seeds_not_unit_start == 0u
                   ? "true" : "false") << ",\n"
           << "  \"dropped_entry_labels\": " << dropped_entries << ",\n"
           << "  \"dispatch_entries\": " << dispatch_entries << ",\n"
           << "  \"page_map_512_hits\": " << page_map_512_hits << ",\n"
           << "  \"page_map_512_hit_rate\": "
           << (dispatch_entries == 0u ? 0.0
               : static_cast<double>(page_map_512_hits) /
                     static_cast<double>(dispatch_entries)) << ",\n"
           << "  \"two_level_hits\": " << two_level_hits << ",\n"
           << "  \"two_level_hit_rate\": "
           << (dispatch_entries == 0u ? 0.0
               : static_cast<double>(two_level_hits) /
                     static_cast<double>(dispatch_entries)) << ",\n"
           << "  \"max_unit_instructions\": " << max_unit_instructions << ",\n"
           << "  \"max_unit_span_bytes\": " << max_unit_span << ",\n"
           << "  \"part_manifest\": [\n";
    for (std::size_t part_index = 0u; part_index < part_count; ++part_index) {
        const auto &part = part_info[part_index];
        report << "    {\"file\": \"" << generated_part_file_name(part_index)
               << "\", \"register\": \""
               << generated_part_register_name(symbol_slug, part_index)
               << "\", \"units\": " << part.units
               << ", \"bytes\": " << part.bytes
               << ", \"file_bytes\": " << part.file_bytes
               << ", \"first\": \"" << psprecomp::hex32(part.first_address)
               << "\", \"last\": \"" << psprecomp::hex32(part.last_address) << "\"}"
               << (part_index + 1u < part_count ? "," : "") << "\n";
    }
    report << "  ]\n}\n";
    write_text_if_changed(output_dir / "auto_codegen_report.json", report.str());

    std::cout << "Automatic global codegen completed\n"
              << "  function seeds:    " << program.seeds.size() << "\n"
              << "  covered seeds:     " << seeds_covered << "\n"
              << "  seeds not unit:    " << seeds_not_unit_start << "\n"
              << "  emitted code PCs:  " << program.covered_labels.size() << "\n"
              << "  registered blocks: " << registered_entries << "\n"
              << "  source units:      " << units.size() << "\n"
              << "  source parts:      " << part_count << "\n"
              << "  max part bytes:    " << [&] {
                     std::size_t maximum = 0u;
                     for (const auto &part : part_info) maximum = std::max(maximum, part.bytes);
                     return maximum;
                 }() << "\n"
              << "  import wrappers:   " << imports.size() << "\n"
              << "  page map 512B:     " << page_map_512_hits << "/" << dispatch_entries
              << " (" << (dispatch_entries == 0u ? 0.0
                   : 100.0 * static_cast<double>(page_map_512_hits) /
                         static_cast<double>(dispatch_entries)) << "%)\n"
              << "  two-level map:     " << two_level_hits << "/" << dispatch_entries
              << " (" << (dispatch_entries == 0u ? 0.0
                   : 100.0 * static_cast<double>(two_level_hits) /
                         static_cast<double>(dispatch_entries)) << "%)\n"
              << "  coverage:          "
              << (coverage_missing == 0u && coverage_duplicate == 0u && coverage_unreachable == 0u &&
                          seeds_not_unit_start == 0u
                      ? "exact" : "MISMATCH")
              << " (missing=" << coverage_missing
              << " duplicate=" << coverage_duplicate
              << " unreachable=" << coverage_unreachable
              << " truncadas_por_vfpu=" << coverage_truncated << ")\n"
              << "  output:            " << output_dir.string() << "\n";
    return seeds_not_unit_start == 0u ? 0 : 1;
}

} // namespace

int main(int argc, char **argv) {
    try {
        if (argc >= 4 && std::string_view(argv[2]) == "--auto") {
            std::uint32_t load_base = psprecomp::kDefaultPspUserLoadBase;
            // El span ya no define la unidad (una unidad = una semilla): actua
            // como tope maximo por unidad. 8 KB parte solo las funciones
            // gigantes y mantiene toda funcion individual por debajo de un
            // tamano razonable de compilacion. 0 lo desactiva.
            std::uint32_t unit_span = 0x2000u;
            std::filesystem::path seeds;
            int parts = 0;
            std::size_t part_bytes = 3u * 1024u * 1024u;
            std::string slug;
            int positional = 0;
            for (int i = 4; i < argc; ++i) {
                const std::string_view argument = argv[i];
                if (argument == "--parts") {
                    if (i + 1 >= argc) throw psprecomp::Error("--parts necesita un valor");
                    parts = std::stoi(argv[++i]);
                    if (parts <= 0) throw psprecomp::Error("--parts debe ser > 0");
                } else if (argument == "--part-bytes") {
                    if (i + 1 >= argc) throw psprecomp::Error("--part-bytes necesita un valor");
                    part_bytes = static_cast<std::size_t>(std::stoull(argv[++i], nullptr, 0));
                } else if (argument == "--slug") {
                    if (i + 1 >= argc) throw psprecomp::Error("--slug necesita un valor");
                    slug = argv[++i];
                    if (slug.empty()) throw psprecomp::Error("--slug vacio");
                    for (const char c : slug) {
                        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_')
                            throw psprecomp::Error("--slug solo admite [A-Za-z0-9_]: " + slug);
                    }
                } else if (argument == "--help" || argument == "-h") {
                    std::cout << "  psp_recomp <ELF> --auto <generated_dir> [load_base_hex]"
                                 " [tope_unidad_bytes=8192] [seeds_csv]"
                                 " [--parts N | --part-bytes B] [--slug modulo]\n";
                    return 0;
                } else if (positional == 0) {
                    load_base = static_cast<std::uint32_t>(std::stoul(argv[i], nullptr, 0));
                    ++positional;
                } else if (positional == 1) {
                    unit_span = static_cast<std::uint32_t>(std::stoul(argv[i], nullptr, 0));
                    ++positional;
                } else if (positional == 2) {
                    seeds = argv[i];
                    ++positional;
                } else {
                    throw psprecomp::Error("Argumento sobrante en --auto: " +
                                           std::string(argument));
                }
            }
            if ((unit_span & 3u) != 0u)
                throw psprecomp::Error("unit_span_bytes must be 4-byte aligned");
            return generate_auto(argv[1], argv[3], load_base, unit_span, seeds,
                                 parts, part_bytes, slug);
        }
        if (argc == 4) return generate_manual(argv[1], argv[2], argv[3]);
        std::cerr << "Usage:\n"
                  << "  psp_recomp <ELF> <functions.csv> <generated_manifest.cpp>\n"
                  << "  psp_recomp <ELF> --auto <generated_dir> [load_base_hex] [tope_unidad_bytes=8192] [seeds_csv]\n"
                  << "    [--parts N | --part-bytes B] [--slug modulo]\n"
                  << "    --auto particiona en una unidad por semilla de funcion y agrupa\n"
                  << "    muchas unidades por .cpp; el span es solo el tope maximo de unidad\n"
                  << "    (0 = sin tope). Por defecto ~3 MB de fuente por parte.\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << "psp_recomp error: " << e.what() << "\n";
        return 1;
    }
}
