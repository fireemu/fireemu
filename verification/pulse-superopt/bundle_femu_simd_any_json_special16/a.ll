; ModuleID = '/var/folders/jg/z7b_f7ks63qgfy62kzd3td440000gn/T/tmp4t7zc4tc/a_femu_simd_first_json_special16/pulse_opt_target.c'
source_filename = "/var/folders/jg/z7b_f7ks63qgfy62kzd3td440000gn/T/tmp4t7zc4tc/a_femu_simd_first_json_special16/pulse_opt_target.c"
target datalayout = "e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-n32:64-S128-Fn32"
target triple = "arm64-apple-macosx14.0.0"

; Function Attrs: mustprogress nofree norecurse nosync nounwind ssp willreturn memory(argmem: read) uwtable(sync)
define range(i32 0, 2) i32 @pulse_opt_target(ptr noundef readonly captures(none) %0) local_unnamed_addr #0 {
  %2 = load <16 x i8>, ptr %0, align 1
  %3 = icmp ult <16 x i8> %2, splat (i8 32)
  %4 = icmp eq <16 x i8> %2, splat (i8 34)
  %5 = icmp eq <16 x i8> %2, splat (i8 92)
  %6 = or <16 x i1> %4, %5
  %7 = or <16 x i1> %3, %6
  %8 = sext <16 x i1> %7 to <16 x i8>
  %9 = bitcast <16 x i8> %8 to <8 x i16>
  %10 = lshr <8 x i16> %9, splat (i16 4)
  %11 = trunc <8 x i16> %10 to <8 x i8>
  %12 = bitcast <8 x i8> %11 to i64
  %13 = tail call range(i64 0, 65) i64 @llvm.cttz.i64(i64 %12, i1 false)
  %14 = and i64 %13, 124
  %15 = icmp ne i64 %14, 64
  %16 = zext i1 %15 to i32
  ret i32 %16
}

; Function Attrs: mustprogress nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare i64 @llvm.cttz.i64(i64, i1 immarg) #1

attributes #0 = { mustprogress nofree norecurse nosync nounwind ssp willreturn memory(argmem: read) uwtable(sync) "frame-pointer"="non-leaf-no-reserve" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="apple-m5" "target-features"="+aes,+bf16,+bti,+ccidx,+complxnum,+crc,+cssc,+dit,+dotprod,+flagm,+fp-armv8,+fp16fml,+fpac,+fullfp16,+hbc,+i8mm,+jsconv,+lse,+mte,+neon,+pauth,+perfmon,+predres,+ras,+rcpc,+rdm,+sb,+sha2,+sha3,+sme,+sme-b16b16,+sme-f16f16,+sme-f64f64,+sme-i16i64,+sme2,+sme2p1,+spe-eef,+specres2,+ssbs,+sve-b16b16,+v8.1a,+v8.2a,+v8.3a,+v8.4a,+v8.5a,+v8.6a,+v8.7a,+v8a,+wfxt" }
attributes #1 = { mustprogress nocallback nofree nosync nounwind speculatable willreturn memory(none) }

!llvm.module.flags = !{!0, !1, !2, !3, !4}
!llvm.ident = !{!5}

!0 = !{i32 2, !"SDK Version", [2 x i32] [i32 27, i32 3]}
!1 = !{i32 1, !"wchar_size", i32 4}
!2 = !{i32 8, !"PIC Level", i32 2}
!3 = !{i32 7, !"uwtable", i32 1}
!4 = !{i32 7, !"frame-pointer", i32 4}
!5 = !{!"Homebrew clang version 22.1.8"}
