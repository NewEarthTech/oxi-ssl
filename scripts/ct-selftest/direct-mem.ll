; Direct calls to the C memory functions, which Rust code reaches only as
; LLVM intrinsics: the scanner checks their addresses and lengths, and
; follows the bytes they copy, as it does for the intrinsics.
;
; ct-selftest copy_len: s => memcpy with a secret address or length
; ct-selftest move_len: s => memmove with a secret address or length
; ct-selftest set_len: s => memset with a secret address or length
; ct-selftest copy_then_branch: s => br on a secret condition
; ct-selftest copy_fixed: s => clean

define void @copy_len(ptr %s, ptr %out) !dbg !10 {
  %n8 = load i8, ptr %s, align 1, !dbg !20
  %n = zext i8 %n8 to i64, !dbg !20
  %r = call ptr @memcpy(ptr %out, ptr %s, i64 %n), !dbg !21
  ret void, !dbg !21
}

define void @move_len(ptr %s, ptr %out) !dbg !11 {
  %n8 = load i8, ptr %s, align 1, !dbg !22
  %n = zext i8 %n8 to i64, !dbg !22
  %r = call ptr @memmove(ptr %out, ptr %s, i64 %n), !dbg !23
  ret void, !dbg !23
}

define void @set_len(ptr %s, ptr %out) !dbg !12 {
  %n8 = load i8, ptr %s, align 1, !dbg !24
  %n = zext i8 %n8 to i64, !dbg !24
  %r = call ptr @memset(ptr %out, i32 0, i64 %n), !dbg !25
  ret void, !dbg !25
}

define i1 @copy_then_branch(ptr %s) !dbg !13 {
  %buf = alloca [32 x i8], align 1
  %r = call ptr @memcpy(ptr %buf, ptr %s, i64 32), !dbg !26
  %b = load i8, ptr %buf, align 1, !dbg !27
  %c = icmp eq i8 %b, 90, !dbg !27
  br i1 %c, label %yes, label %no, !dbg !27

yes:
  ret i1 true, !dbg !27

no:
  ret i1 false, !dbg !27
}

define void @copy_fixed(ptr %s, ptr %out) !dbg !14 {
  %r = call ptr @memcpy(ptr %out, ptr %s, i64 32), !dbg !28
  %x = load i8, ptr %out, align 1, !dbg !28
  %y = xor i8 %x, 17, !dbg !28
  store i8 %y, ptr %out, align 1, !dbg !28
  ret void, !dbg !28
}

declare ptr @memcpy(ptr, ptr, i64)
declare ptr @memmove(ptr, ptr, i64)
declare ptr @memset(ptr, i32, i64)

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!1}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !2, producer: "hand-written", isOptimized: true, runtimeVersion: 0, emissionKind: LineTablesOnly)
!1 = !{i32 2, !"Debug Info Version", i32 3}
!2 = !DIFile(filename: "scripts/ct-selftest/direct-mem.ll", directory: ".")
!3 = !DISubroutineType(types: !4)
!4 = !{}
!10 = distinct !DISubprogram(name: "copy_len", scope: !2, file: !2, line: 11, type: !3, scopeLine: 11, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!11 = distinct !DISubprogram(name: "move_len", scope: !2, file: !2, line: 18, type: !3, scopeLine: 18, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!12 = distinct !DISubprogram(name: "set_len", scope: !2, file: !2, line: 25, type: !3, scopeLine: 25, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!13 = distinct !DISubprogram(name: "copy_then_branch", scope: !2, file: !2, line: 32, type: !3, scopeLine: 32, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!14 = distinct !DISubprogram(name: "copy_fixed", scope: !2, file: !2, line: 46, type: !3, scopeLine: 46, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!20 = !DILocation(line: 12, column: 3, scope: !10)
!21 = !DILocation(line: 14, column: 3, scope: !10)
!22 = !DILocation(line: 19, column: 3, scope: !11)
!23 = !DILocation(line: 21, column: 3, scope: !11)
!24 = !DILocation(line: 26, column: 3, scope: !12)
!25 = !DILocation(line: 28, column: 3, scope: !12)
!26 = !DILocation(line: 34, column: 3, scope: !13)
!27 = !DILocation(line: 35, column: 3, scope: !13)
!28 = !DILocation(line: 47, column: 3, scope: !14)
