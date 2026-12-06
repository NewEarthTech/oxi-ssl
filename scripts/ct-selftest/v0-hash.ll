; A call into another crate whose symbol's crate hash holds what reads as a
; crate root running to the end of the symbol: `C30` here, with 30
; characters after it, as a hash with `C48` did in symm's CBC core on
; riscv64. The scanner reads the path where V0 says it ends, so the call is
; the other crate's, and that crate's root covers it.
;
; ct-selftest hashed_call: s --rooted other:oxi_ssl_ct_other:7decrypt:0 => clean; lists oxi_ssl_ct_other::cbc::decrypt

define void @hashed_call(ptr %s) !dbg !10 {
  call void @_RNvNtCsaC30_16oxi_ssl_ct_other3cbc7decrypt(ptr %s), !dbg !20
  ret void, !dbg !20
}

declare void @_RNvNtCsaC30_16oxi_ssl_ct_other3cbc7decrypt(ptr)

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!1}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !2, producer: "hand-written", isOptimized: true, runtimeVersion: 0, emissionKind: LineTablesOnly)
!1 = !{i32 2, !"Debug Info Version", i32 3}
!2 = !DIFile(filename: "scripts/ct-selftest/v0-hash.ll", directory: ".")
!3 = !DISubroutineType(types: !4)
!4 = !{}
!10 = distinct !DISubprogram(name: "hashed_call", scope: !2, file: !2, line: 9, type: !3, scopeLine: 9, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!20 = !DILocation(line: 10, column: 3, scope: !10)
