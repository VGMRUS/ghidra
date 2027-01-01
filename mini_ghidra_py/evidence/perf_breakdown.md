# Desglose de rendimiento por def/class (cProfile, suma 6 corpus)

Generado: 2027-01-01, sobre commit inc.231 (tras inc.229+230+231).
Metodo: cProfile por corpus (un proceso por corpus), print_function de las
324 funciones; self-time = tiempo en el propio cuerpo de la def.
Nota: cProfile infla ~3-4x; usar para proporciones y conteos, no absolutos.
Comparar con perf_breakdown_inc228.md (antes de inc.229/230/231).

== arm32: self-time(minighidra)=3.56s
== be: self-time(minighidra)=6.46s
== o0: self-time(minighidra)=2.72s
== o3: self-time(minighidra)=4.93s
== pe: self-time(minighidra)=3.33s
== thumb: self-time(minighidra)=3.64s

### TOP por SELF TIME (tottime) - suma 6 corpus
   1.254s self    3.655s cum      117,851 calls  ArmArtifactsBuilder._local_decl_type  (minighidra/arm_print.py:30637)
   0.740s self    0.745s cum    6,442,871 calls  SSAFunction.value  (minighidra/ssa.py:242)
   0.645s self    1.214s cum          993 calls  _offset_zero_access  (minighidra/arm_infer.py:3596)
   0.630s self    1.400s cum      257,264 calls  ArmArtifactsBuilder._producer_signedness_compute_body  (minighidra/arm_print.py:30369)
   0.577s self    2.104s cum      180,077 calls  EmitPrettyPrint.scan  (minighidra/emit.py:1532)
   0.565s self    2.182s cum          340 calls  SSAHeritage._rename  (minighidra/ssa.py:1889)
   0.514s self    0.621s cum          327 calls  _ArmRenderer._prepare_names  (minighidra/arm_decompiler.py:129)
   0.505s self    0.755s cum      177,813 calls  ArmArtifactsBuilder._flow_param_name  (minighidra/arm_print.py:6550)
   0.495s self    2.895s cum      111,726 calls  ArmArtifactsBuilder._folded_pieces  (minighidra/arm_print.py:8186)
   0.408s self    3.838s cum      118,002 calls  ArmArtifactsBuilder._operation_expr  (minighidra/arm_print.py:8770)
   0.386s self    3.304s cum      177,862 calls  ArmArtifactsBuilder._value_ref  (minighidra/arm_print.py:7929)
   0.350s self    0.500s cum      501,966 calls  <genexpr> @1135  (minighidra/ssa.py:1135)
   0.347s self    1.256s cum       20,022 calls  EmitPrettyPrint.advanceleft  (minighidra/emit.py:1517)
   0.343s self    0.456s cum      113,719 calls  ArmArtifactsBuilder._local_width_for_name  (minighidra/arm_print.py:6456)
   0.338s self    1.489s cum      602,340 calls  ArmArtifactsBuilder._producer_signedness_compute  (minighidra/arm_print.py:30348)
   0.325s self    0.745s cum      180,077 calls  EmitPrettyPrint._print_token  (minighidra/emit.py:1435)
   0.317s self    0.318s cum      376,277 calls  TokenSplit.__init__  (minighidra/emit.py:936)
   0.291s self    1.670s cum          327 calls  ArmArtifactsBuilder._rename_phi_groups  (minighidra/arm_print.py:6911)
   0.285s self    0.369s cum      168,116 calls  ArmArtifactsBuilder._lane_root_offset  (minighidra/arm_print.py:10060)
   0.276s self    0.695s cum          374 calls  _live_read_value_ids  (minighidra/arm_infer.py:4672)
   0.256s self    3.635s cum      111,813 calls  ArmArtifactsBuilder._pieces_expr  (minighidra/arm_print.py:8104)
   0.256s self    0.505s cum      390,699 calls  trace_value  (minighidra/arm_infer.py:1149)
   0.243s self    0.656s cum          763 calls  _value_is_unsigned  (minighidra/arm_infer.py:3918)
   0.226s self    3.412s cum      278,529 calls  ArmArtifactsBuilder._resolve_alias  (minighidra/arm_print.py:6393)
   0.212s self    0.265s cum      119,279 calls  TokenSplit.do_print  (minighidra/emit.py:1208)
   0.211s self    1.547s cum      654,712 calls  ArmArtifactsBuilder._producer_signedness  (minighidra/arm_print.py:30335)
   0.198s self    0.273s cum      143,315 calls  ArmArtifactsBuilder._mt_roots  (minighidra/arm_print.py:7182)
   0.180s self    0.718s cum          340 calls  SSAHeritage._collect_use_def  (minighidra/ssa.py:1200)
   0.178s self    0.306s cum      265,345 calls  CircularQueue.push  (minighidra/emit.py:1354)
   0.176s self    0.589s cum          327 calls  ArmArtifactsBuilder._collect_implied_values  (minighidra/arm_print.py:3208)
   0.174s self    0.248s cum      228,322 calls  _enqueue  (minighidra/arm_infer.py:3638)
   0.174s self    0.674s cum       94,900 calls  _locations_for_varnode @1128  (minighidra/ssa.py:1128)
   0.155s self    8.635s cum          327 calls  ArmArtifactsBuilder.build  (minighidra/arm_print.py:28453)
   0.153s self   19.448s cum          327 calls  ArmArtifactsBuilder.__init__  (minighidra/arm_print.py:1175)
   0.151s self    0.211s cum      193,612 calls  ArmArtifactsBuilder.follow  (minighidra/arm_print.py:4096)

### TOP por CUMULATIVE (incluye callees) - suma 6 corpus
   0.021s self   32.381s cum          330 calls  Analyzer.print_function  (minighidra/analysis.py:2553)
   0.153s self   19.448s cum          327 calls  ArmArtifactsBuilder.__init__  (minighidra/arm_print.py:1175)
   0.155s self    8.635s cum          327 calls  ArmArtifactsBuilder.build  (minighidra/arm_print.py:28453)
   0.029s self    5.684s cum          340 calls  Analyzer.ssa  (minighidra/analysis.py:2824)
   0.006s self    4.335s cum          340 calls  SSAHeritage.build  (minighidra/ssa.py:420)
   0.029s self    4.251s cum          340 calls  infer_arm_signature  (minighidra/arm_infer.py:495)
   0.408s self    3.838s cum      118,002 calls  ArmArtifactsBuilder._operation_expr  (minighidra/arm_print.py:8770)
   0.004s self    3.773s cum          327 calls  PrintC.doc_function  (minighidra/printc.py:624)
   1.254s self    3.655s cum      117,851 calls  ArmArtifactsBuilder._local_decl_type  (minighidra/arm_print.py:30637)
   0.256s self    3.635s cum      111,813 calls  ArmArtifactsBuilder._pieces_expr  (minighidra/arm_print.py:8104)
   0.132s self    3.554s cum      155,885 calls  ArmArtifactsBuilder._operand_expr  (minighidra/arm_print.py:8077)
   0.060s self    3.517s cum          327 calls  ArmArtifactsBuilder._apply_implied_size_cap  (minighidra/arm_print.py:3806)
   0.226s self    3.412s cum      278,529 calls  ArmArtifactsBuilder._resolve_alias  (minighidra/arm_print.py:6393)
   0.071s self    3.323s cum          327 calls  ArmArtifactsBuilder._local_declarations  (minighidra/arm_print.py:32006)
   0.386s self    3.304s cum      177,862 calls  ArmArtifactsBuilder._value_ref  (minighidra/arm_print.py:7929)
   0.008s self    2.993s cum          654 calls  PrintC._emit_function_body  (minighidra/printc.py:652)
   0.149s self    2.914s cum          334 calls  _integer_register_parameters  (minighidra/arm_infer.py:1392)
   0.495s self    2.895s cum      111,726 calls  ArmArtifactsBuilder._folded_pieces  (minighidra/arm_print.py:8186)
   0.091s self    2.848s cum       74,588 calls  ArmArtifactsBuilder._assign_local_display  (minighidra/arm_print.py:6481)
   0.082s self    2.750s cum       74,564 calls  ArmArtifactsBuilder._local_kind  (minighidra/arm_print.py:31046)
   0.002s self    2.442s cum          654 calls  PrintC.emit_block_graph  (minighidra/printc.py:2394)
   0.007s self    2.429s cum        4,144 calls  PrintC.emit_block  (minighidra/printc.py:2358)
   0.565s self    2.182s cum          340 calls  SSAHeritage._rename  (minighidra/ssa.py:1889)
   0.026s self    2.150s cum        2,656 calls  PrintC.emit_block_basic  (minighidra/printc.py:2482)
   0.577s self    2.104s cum      180,077 calls  EmitPrettyPrint.scan  (minighidra/emit.py:1532)
   0.008s self    1.992s cum          818 calls  PrintC.emit_block_ls  (minighidra/printc.py:2903)
   0.013s self    1.862s cum        4,010 calls  PrintC.emit_statement  (minighidra/printc.py:2273)
   0.291s self    1.670s cum          327 calls  ArmArtifactsBuilder._rename_phi_groups  (minighidra/arm_print.py:6911)
   0.032s self    1.631s cum        5,741 calls  ArmArtifactsBuilder._render_expr  (minighidra/arm_print.py:9621)
   0.005s self    1.614s cum          327 calls  _probe_goto_targets  (minighidra/printc.py:3792)
   0.011s self    1.597s cum          374 calls  PrintC.emit_block_if  (minighidra/printc.py:2989)
   0.211s self    1.547s cum      654,712 calls  ArmArtifactsBuilder._producer_signedness  (minighidra/arm_print.py:30335)
   0.338s self    1.489s cum      602,340 calls  ArmArtifactsBuilder._producer_signedness_compute  (minighidra/arm_print.py:30348)
   0.630s self    1.400s cum      257,264 calls  ArmArtifactsBuilder._producer_signedness_compute_body  (minighidra/arm_print.py:30369)
   0.026s self    1.329s cum       20,933 calls  ArmArtifactsBuilder._operation_lines  (minighidra/arm_print.py:13883)

### POR CLASS (self time)
  11.657s self   98.471s cum    9,914,674 calls  arm_print.py::ArmArtifactsBuilder
   3.091s self   16.187s cum    2,655,152 calls  arm_infer.py::(module)
   2.388s self   13.839s cum    1,609,528 calls  ssa.py::SSAHeritage
   1.576s self    7.838s cum      870,440 calls  emit.py::EmitPrettyPrint
   0.943s self    1.054s cum    6,515,273 calls  ssa.py::SSAFunction
   0.821s self    0.891s cum    2,265,746 calls  emit.py::TokenSplit
   0.686s self    1.465s cum      417,568 calls  arm_decompiler.py::_ArmRenderer
   0.519s self    1.113s cum    1,914,548 calls  emit.py::CircularQueue
   0.345s self    3.526s cum      159,478 calls  sleigh.py::SleighTranslator
   0.343s self    0.601s cum      366,626 calls  decompiler.py::(module)
   0.293s self    4.040s cum      197,839 calls  printlanguage.py::PrintLanguage
   0.280s self   27.149s cum      111,947 calls  printc.py::PrintC
   0.235s self    0.665s cum      237,418 calls  printlanguage_rpn.py::RpnTokenStack
   0.145s self    2.270s cum       51,507 calls  decompiler.py::SemanticDecompiler
   0.113s self    0.230s cum      300,510 calls  emit.py::EmitNoMarkup
   0.111s self    1.263s cum       58,804 calls  printlanguage_rpn.py::PrintLanguageRpn
   0.100s self    0.255s cum      286,521 calls  arm_print.py::(module)
   0.074s self    1.857s cum       24,849 calls  printc.py::(module)
   0.066s self    0.447s cum       37,063 calls  collapse.py::CollapseStructure
   0.065s self    0.183s cum       25,583 calls  c_ast.py::(module)

### POR MODULO (self time)
  11.757s  arm_print.py
   3.444s  ssa.py
   3.104s  arm_infer.py
   3.062s  emit.py
   0.686s  arm_decompiler.py
   0.489s  decompiler.py
   0.408s  sleigh.py
   0.375s  printc.py
   0.346s  printlanguage_rpn.py
   0.319s  printlanguage.py
   0.163s  printdoc.py
   0.147s  block.py
   0.101s  c_ast.py
   0.074s  collapse.py
   0.056s  analysis.py
   0.026s  model.py
   0.026s  typesys.py
   0.025s  arm_abi.py
   0.019s  abi.py
   0.013s  tracedag.py
   0.004s  paramid.py
   0.001s  prototype.py
   0.001s  arm_backend.py

### TOP-15 SELF POR CORPUS
-- arm32 (3.56s self)
     0.314s self   0.594s cum         155 calls  arm_infer.py:3596 _offset_zero_access
     0.116s self   0.490s cum          68 calls  ssa.py:1889 SSAHeritage._rename
     0.110s self   0.285s cum      14,214 calls  arm_print.py:30637 ArmArtifactsBuilder._local_decl_type
     0.096s self   0.348s cum      28,880 calls  emit.py:1532 EmitPrettyPrint.scan
     0.096s self   0.156s cum      31,893 calls  arm_print.py:6550 ArmArtifactsBuilder._flow_param_name
     0.087s self   0.124s cum     112,148 calls  arm_infer.py:3638 _enqueue
     0.075s self   0.103s cum      94,785 calls  ssa.py:1135 <genexpr> @1135
     0.069s self   0.070s cum     568,026 calls  ssa.py:242 SSAFunction.value
     0.059s self   0.141s cum          88 calls  arm_infer.py:4672 _live_read_value_ids
     0.057s self   0.207s cum       3,307 calls  emit.py:1517 EmitPrettyPrint.advanceleft
     0.054s self   0.124s cum      28,880 calls  emit.py:1435 EmitPrettyPrint._print_token
     0.046s self   0.046s cum      69,680 calls  emit.py:936 TokenSplit.__init__
     0.038s self   0.285s cum          68 calls  arm_print.py:6911 ArmArtifactsBuilder._rename_phi_groups
     0.036s self   0.131s cum          68 calls  ssa.py:1200 SSAHeritage._collect_use_def
     0.036s self   0.077s cum      19,795 calls  arm_print.py:30369 ArmArtifactsBuilder._producer_signedness_compute_body
-- be (6.46s self)
     0.539s self   1.708s cum      47,068 calls  arm_print.py:30637 ArmArtifactsBuilder._local_decl_type
     0.331s self   0.733s cum     108,555 calls  arm_print.py:30369 ArmArtifactsBuilder._producer_signedness_compute_body
     0.241s self   0.242s cum   2,248,481 calls  ssa.py:242 SSAFunction.value
     0.192s self   1.160s cum      50,174 calls  arm_print.py:8186 ArmArtifactsBuilder._folded_pieces
     0.175s self   1.494s cum      93,233 calls  arm_print.py:7929 ArmArtifactsBuilder._value_ref
     0.163s self   1.733s cum      50,393 calls  arm_print.py:8770 ArmArtifactsBuilder._operation_expr
     0.156s self   0.749s cum     297,007 calls  arm_print.py:30348 ArmArtifactsBuilder._producer_signedness_compute
     0.152s self   0.203s cum      46,474 calls  arm_print.py:6456 ArmArtifactsBuilder._local_width_for_name
     0.137s self   0.197s cum      49,059 calls  arm_print.py:6550 ArmArtifactsBuilder._flow_param_name
     0.124s self   0.145s cum          48 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.117s self   0.426s cum      37,758 calls  emit.py:1532 EmitPrettyPrint.scan
     0.112s self   1.617s cum      50,157 calls  arm_print.py:8104 ArmArtifactsBuilder._pieces_expr
     0.111s self   0.143s cum      68,770 calls  arm_print.py:10060 ArmArtifactsBuilder._lane_root_offset
     0.100s self   0.768s cum     334,503 calls  arm_print.py:30335 ArmArtifactsBuilder._producer_signedness
     0.080s self   0.350s cum          52 calls  ssa.py:1889 SSAHeritage._rename
-- o0 (2.72s self)
     0.173s self   0.344s cum     272,480 calls  arm_infer.py:1149 trace_value
     0.165s self   0.189s cum          47 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.101s self   0.346s cum      30,363 calls  arm_infer.py:1182 trace_operand
     0.082s self   0.083s cum     678,723 calls  ssa.py:242 SSAFunction.value
     0.081s self   0.307s cum          47 calls  ssa.py:1889 SSAHeritage._rename
     0.072s self   0.198s cum      12,253 calls  arm_print.py:30637 ArmArtifactsBuilder._local_decl_type
     0.070s self   0.070s cum      43,693 calls  emit.py:936 TokenSplit.__init__
     0.056s self   0.194s cum         173 calls  arm_infer.py:3918 _value_is_unsigned
     0.055s self   0.200s cum      15,493 calls  emit.py:1532 EmitPrettyPrint.scan
     0.041s self   0.098s cum         224 calls  arm_infer.py:1252 _slot_reaching_stores
     0.036s self   0.064s cum      81,906 calls  ssa.py:1135 <genexpr> @1135
     0.036s self   0.089s cum          47 calls  arm_infer.py:4672 _live_read_value_ids
     0.033s self   0.120s cum       1,845 calls  emit.py:1517 EmitPrettyPrint.advanceleft
     0.032s self   0.117s cum          47 calls  ssa.py:1200 SSAHeritage._collect_use_def
     0.032s self   0.072s cum      15,493 calls  emit.py:1435 EmitPrettyPrint._print_token
-- o3 (4.93s self)
     0.235s self   0.691s cum      14,969 calls  arm_print.py:30637 ArmArtifactsBuilder._local_decl_type
     0.182s self   0.183s cum   1,600,784 calls  ssa.py:242 SSAFunction.value
     0.165s self   1.000s cum      37,785 calls  arm_print.py:8186 ArmArtifactsBuilder._folded_pieces
     0.145s self   1.105s cum      62,868 calls  arm_print.py:7929 ArmArtifactsBuilder._value_ref
     0.141s self   1.195s cum      43,582 calls  arm_print.py:8770 ArmArtifactsBuilder._operation_expr
     0.136s self   0.309s cum      60,039 calls  arm_print.py:30369 ArmArtifactsBuilder._producer_signedness_compute_body
     0.136s self   0.176s cum      77,944 calls  arm_print.py:10060 ArmArtifactsBuilder._lane_root_offset
     0.112s self   0.162s cum      40,514 calls  arm_print.py:6550 ArmArtifactsBuilder._flow_param_name
     0.103s self   0.374s cum      35,114 calls  emit.py:1532 EmitPrettyPrint.scan
     0.089s self   0.383s cum          48 calls  arm_print.py:6911 ArmArtifactsBuilder._rename_phi_groups
     0.088s self   1.227s cum      37,884 calls  arm_print.py:8104 ArmArtifactsBuilder._pieces_expr
     0.083s self   0.103s cum          48 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.078s self   0.283s cum          52 calls  ssa.py:1889 SSAHeritage._rename
     0.074s self   0.126s cum         106 calls  arm_infer.py:3918 _value_is_unsigned
     0.070s self   0.323s cum     128,068 calls  arm_print.py:30348 ArmArtifactsBuilder._producer_signedness_compute
-- pe (3.33s self)
     0.198s self   0.504s cum      16,518 calls  arm_print.py:30637 ArmArtifactsBuilder._local_decl_type
     0.105s self   0.153s cum      37,119 calls  arm_print.py:6550 ArmArtifactsBuilder._flow_param_name
     0.104s self   0.383s cum      34,102 calls  emit.py:1532 EmitPrettyPrint.scan
     0.102s self   0.367s cum          53 calls  ssa.py:1889 SSAHeritage._rename
     0.092s self   0.113s cum          48 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.091s self   0.092s cum     773,359 calls  ssa.py:242 SSAFunction.value
     0.072s self   0.169s cum      36,983 calls  arm_print.py:30369 ArmArtifactsBuilder._producer_signedness_compute_body
     0.067s self   0.086s cum      64,998 calls  ssa.py:1135 <genexpr> @1135
     0.063s self   0.229s cum       3,715 calls  emit.py:1517 EmitPrettyPrint.advanceleft
     0.059s self   0.136s cum      34,102 calls  emit.py:1435 EmitPrettyPrint._print_token
     0.056s self   0.074s cum      16,022 calls  arm_print.py:6456 ArmArtifactsBuilder._local_width_for_name
     0.048s self   0.134s cum      11,547 calls  ssa.py:1128 _locations_for_varnode @1128
     0.045s self   0.298s cum          48 calls  arm_print.py:6911 ArmArtifactsBuilder._rename_phi_groups
     0.042s self   0.181s cum      72,952 calls  arm_print.py:30348 ArmArtifactsBuilder._producer_signedness_compute
     0.040s self   0.049s cum      22,956 calls  emit.py:1208 TokenSplit.do_print
-- thumb (3.64s self)
     0.297s self   0.567s cum         155 calls  arm_infer.py:3596 _offset_zero_access
     0.109s self   0.136s cum      86,598 calls  ssa.py:1135 <genexpr> @1135
     0.107s self   0.386s cum          68 calls  ssa.py:1889 SSAHeritage._rename
     0.102s self   0.374s cum      28,730 calls  emit.py:1532 EmitPrettyPrint.scan
     0.100s self   0.269s cum      12,829 calls  arm_print.py:30637 ArmArtifactsBuilder._local_decl_type
     0.085s self   0.086s cum      69,530 calls  emit.py:936 TokenSplit.__init__
     0.085s self   0.121s cum     112,094 calls  arm_infer.py:3638 _enqueue
     0.075s self   0.076s cum     573,498 calls  ssa.py:242 SSAFunction.value
     0.061s self   0.223s cum       3,291 calls  emit.py:1517 EmitPrettyPrint.advanceleft
     0.058s self   0.132s cum      28,730 calls  emit.py:1435 EmitPrettyPrint._print_token
     0.057s self   0.137s cum          88 calls  arm_infer.py:4672 _live_read_value_ids
     0.048s self   0.076s cum      15,525 calls  arm_print.py:6550 ArmArtifactsBuilder._flow_param_name
     0.038s self   0.196s cum       6,598 calls  arm_print.py:8186 ArmArtifactsBuilder._folded_pieces
     0.036s self   0.046s cum      18,744 calls  emit.py:1208 TokenSplit.do_print
     0.036s self   0.207s cum          68 calls  arm_print.py:6911 ArmArtifactsBuilder._rename_phi_groups
