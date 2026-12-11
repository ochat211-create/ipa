// language: Swift, file: AuroraVerdictVM.swift, target: iOS 16+, arm64
// Tiny stack virtual machine. The verdict policy is stored as bytecode, so the
// branch that decides clean/degraded/compromised does not exist as one readable
// function in the binary; only the interpreter loop does.
//
// Bytecode is static and built once. The program counter advances through
// AuroraBuildDiversification.mbaAdd, which keeps the MBA identity on the hot
// path instead of leaving it as an unused helper.
import Foundation

enum AuroraVMOp: UInt8 {
    case pushImm    = 0x01
    case loadMask   = 0x02
    case bitAnd     = 0x03
    case bitOr      = 0x04
    case bitNot     = 0x05
    case jumpIfZero = 0x06
    case verdict    = 0x07
    case halt       = 0x08
    case loadAsset  = 0x09
}

enum AuroraVerdictVM {
    enum Fault: Error { case badOpcode, stackUnderflow, badJump, runaway, badVerdict }

    /// 0 = clean, 1 = degraded, 2 = compromised.
    static func verdict(mask: UInt32, hardMask: UInt32, assetIntact: Bool,
                        debugEntitlementBit: UInt32) -> UInt8? {
        var program: [UInt8] = []
        func emit(_ op: AuroraVMOp, _ operand: UInt8 = 0) {
            program.append(op.rawValue)
            if op == .pushImm || op == .jumpIfZero { program.append(operand) }
        }

        // if (mask & hardMask) return 2;
        emit(.pushImm, UInt8(truncatingIfNeeded: hardMask))
        emit(.loadMask)
        emit(.bitAnd)
        emit(.jumpIfZero, 3)
        emit(.verdict, 2)
        emit(.halt)
        // if (mask & ~debugEntitlementBit | !assetIntact) return 1;
        emit(.pushImm, UInt8(truncatingIfNeeded: debugEntitlementBit))
        emit(.bitNot)
        emit(.loadMask)
        emit(.bitAnd)
        emit(.loadAsset)
        emit(.bitOr)
        emit(.jumpIfZero, 3)
        emit(.verdict, 1)
        emit(.halt)
        emit(.verdict, 0)
        emit(.halt)

        return try? execute(program, mask: mask, assetIntact: assetIntact)
    }

    private static func execute(_ code: [UInt8], mask: UInt32, assetIntact: Bool) throws -> UInt8 {
        var stack: [UInt32] = []
        var pc: Int = 0
        var guardCount = 0

        while pc < code.count {
            guardCount = Int(AuroraBuildDiversification.mbaAdd(UInt32(guardCount), 1))
            if guardCount > 256 { throw Fault.runaway }
            let op: AuroraVMOp
            guard let decoded = AuroraVMOp(rawValue: code[pc]) else { throw Fault.badOpcode }
            op = decoded
            pc += 1

            switch op {
            case .pushImm:
                guard pc < code.count else { throw Fault.badOpcode }
                stack.append(UInt32(code[pc]))
                pc += 1
            case .loadMask:
                stack.append(mask)
            case .bitAnd:
                let rhs = try pop(&stack), lhs = try pop(&stack)
                stack.append(lhs & rhs)
            case .bitOr:
                let rhs = try pop(&stack), lhs = try pop(&stack)
                stack.append(lhs | rhs)
            case .bitNot:
                stack.append(try ~pop(&stack))
            case .jumpIfZero:
                guard pc < code.count else { throw Fault.badJump }
                let target = pc + 1 + Int(Int8(bitPattern: code[pc]))
                pc += 1
                guard target >= 0 && target <= code.count else { throw Fault.badJump }
                if try pop(&stack) == 0 { pc = target }
            case .verdict:
                guard pc < code.count, code[pc] <= 2 else { throw Fault.badVerdict }
                return code[pc]
            case .loadAsset:
                stack.append(assetIntact ? 0 : 1)
            case .halt:
                throw Fault.badVerdict
            }
        }
        throw Fault.badVerdict
    }

    private static func pop(_ stack: inout [UInt32]) throws -> UInt32 {
        guard let value = stack.popLast() else { throw Fault.stackUnderflow }
        return value
    }
}
