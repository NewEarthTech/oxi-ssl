; Pointers that safe Rust code never dereferences or returns, which the
; scanner still takes as pointing into the heap, where every secret lives:
; one made from an integer, as only the standard library's own code makes
; one, and one into a callee's own frame, which no function may return.
;
; ct-selftest int_pointer: s => br on a secret condition
; ct-selftest frame_pointer: s => br on a secret condition

define i8 @int_pointer(ptr %s, i64 %address) !dbg !10 {
  %x = load i8, ptr %s, align 1, !dbg !20
  %p = inttoptr i64 %address to ptr, !dbg !21
  %b = load i8, ptr %p, align 1, !dbg !21
  %c = icmp eq i8 %b, 90, !dbg !21
  br i1 %c, label %yes, label %no, !dbg !21

yes:
  ret i8 %x, !dbg !21

no:
  ret i8 0, !dbg !21
}

define ptr @own_slot() !dbg !11 {
  %slot = alloca [8 x i8], align 1
  ret ptr %slot, !dbg !22
}

define i8 @frame_pointer(ptr %s) !dbg !12 {
  %x = load i8, ptr %s, align 1, !dbg !23
  %p = call ptr @own_slot(), !dbg !24
  %b = load i8, ptr %p, align 1, !dbg !24
  %c = icmp eq i8 %b, 90, !dbg !24
  br i1 %c, label %yes, label %no, !dbg !24

yes:
  ret i8 %x, !dbg !24

no:
  ret i8 0, !dbg !24
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!1}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !2, producer: "hand-written", isOptimized: true, runtimeVersion: 0, emissionKind: LineTablesOnly)
!1 = !{i32 2, !"Debug Info Version", i32 3}
!2 = !DIFile(filename: "scripts/ct-selftest/made-pointers.ll", directory: ".")
!3 = !DISubroutineType(types: !4)
!4 = !{}
!10 = distinct !DISubprogram(name: "int_pointer", scope: !2, file: !2, line: 9, type: !3, scopeLine: 9, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!11 = distinct !DISubprogram(name: "own_slot", scope: !2, file: !2, line: 23, type: !3, scopeLine: 23, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!12 = distinct !DISubprogram(name: "frame_pointer", scope: !2, file: !2, line: 28, type: !3, scopeLine: 28, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)
!20 = !DILocation(line: 10, column: 3, scope: !10)
!21 = !DILocation(line: 12, column: 3, scope: !10)
!22 = !DILocation(line: 25, column: 3, scope: !11)
!23 = !DILocation(line: 29, column: 3, scope: !12)
!24 = !DILocation(line: 31, column: 3, scope: !12)
