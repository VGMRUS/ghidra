# Desglose de rendimiento por def/class (cProfile, suma 6 corpus)

Generado: 2027-01-01, sobre commit inc.230 (tras inc.229+230).
Metodo: cProfile por corpus (un proceso por corpus), print_function de las
324 funciones; self-time = tiempo en el propio cuerpo de la def.
Nota: cProfile infla ~3-4x; usar para proporciones y conteos, no absolutos.
Comparar con perf_breakdown_inc228.md (antes de inc.229/230).

== arm32: self-time(minighidra)=3.69s
== be: self-time(minighidra)=7.43s
== o0: self-time(minighidra)=2.75s
== o3: self-time(minighidra)=4.97s
== pe: self-time(minighidra)=3.70s
== thumb: self-time(minighidra)=3.33s

### TOP por SELF TIME (tottime) - suma 6 corpus
   1.320s self    4.479s cum      117,851 calls  ArmArtifactsBuilder._local_decl_type  (minighidra/arm_print.py:30617)
   0.784s self    0.789s cum    6,794,894 calls  SSAFunction.value  (minighidra/ssa.py:242)
   0.654s self    1.228s cum          993 calls  _offset_zero_access  (minighidra/arm_infer.py:3596)
   0.651s self    1.436s cum      257,264 calls  ArmArtifactsBuilder._producer_signedness_compute_body  (minighidra/arm_print.py:30349)
   0.565s self    2.046s cum      180,077 calls  EmitPrettyPrint.scan  (minighidra/emit.py:1518)
   0.553s self    2.030s cum          340 calls  SSAHeritage._rename  (minighidra/ssa.py:1889)
   0.517s self    3.072s cum      111,726 calls  ArmArtifactsBuilder._folded_pieces  (minighidra/arm_print.py:8172)
   0.515s self    0.621s cum          327 calls  _ArmRenderer._prepare_names  (minighidra/arm_decompiler.py:129)
   0.512s self    0.764s cum      177,813 calls  ArmArtifactsBuilder._flow_param_name  (minighidra/arm_print.py:6548)
   0.464s self    4.148s cum      118,002 calls  ArmArtifactsBuilder._operation_expr  (minighidra/arm_print.py:8756)
   0.412s self    3.581s cum      177,862 calls  ArmArtifactsBuilder._value_ref  (minighidra/arm_print.py:7915)
   0.388s self    0.547s cum      143,315 calls  ArmArtifactsBuilder._mt_roots  (minighidra/arm_print.py:7172)
   0.356s self    0.786s cum      241,353 calls  ArmArtifactsBuilder._artifacts_convention  (minighidra/arm_print.py:28421)
   0.353s self    0.354s cum      376,277 calls  TokenSplit.__init__  (minighidra/emit.py:922)
   0.344s self    1.526s cum      602,340 calls  ArmArtifactsBuilder._producer_signedness_compute  (minighidra/arm_print.py:30328)
   0.338s self    1.220s cum       20,022 calls  EmitPrettyPrint.advanceleft  (minighidra/emit.py:1503)
   0.319s self    0.728s cum      180,077 calls  EmitPrettyPrint._print_token  (minighidra/emit.py:1421)
   0.303s self    0.394s cum      168,116 calls  ArmArtifactsBuilder._lane_root_offset  (minighidra/arm_print.py:10046)
   0.273s self    3.906s cum      111,813 calls  ArmArtifactsBuilder._pieces_expr  (minighidra/arm_print.py:8090)
   0.270s self    0.637s cum          374 calls  _live_read_value_ids  (minighidra/arm_infer.py:4662)
   0.257s self    0.344s cum      122,251 calls  <genexpr> @6458  (minighidra/arm_print.py:6458)
   0.255s self    2.004s cum          327 calls  ArmArtifactsBuilder._rename_phi_groups  (minighidra/arm_print.py:6909)
   0.249s self    0.498s cum      390,699 calls  trace_value  (minighidra/arm_infer.py:1149)
   0.243s self    0.965s cum          763 calls  _value_is_unsigned  (minighidra/arm_infer.py:3918)
   0.243s self    0.388s cum      501,966 calls  <genexpr> @1135  (minighidra/ssa.py:1135)
   0.235s self    0.344s cum       39,726 calls  _reaches  (minighidra/arm_infer.py:3940)
   0.232s self    3.942s cum      278,529 calls  ArmArtifactsBuilder._resolve_alias  (minighidra/arm_print.py:6393)
   0.218s self    1.587s cum      654,712 calls  ArmArtifactsBuilder._producer_signedness  (minighidra/arm_print.py:30315)
   0.218s self    0.710s cum          340 calls  SSAHeritage._collect_use_def  (minighidra/ssa.py:1200)
   0.212s self    0.312s cum      242,363 calls  calling_convention_for  (minighidra/abi.py:381)
   0.209s self    0.259s cum      119,279 calls  TokenSplit.do_print  (minighidra/emit.py:1194)
   0.190s self   20.205s cum          327 calls  ArmArtifactsBuilder.__init__  (minighidra/arm_print.py:1175)
   0.181s self    0.309s cum      265,345 calls  CircularQueue.push  (minighidra/emit.py:1340)
   0.178s self    0.597s cum          327 calls  ArmArtifactsBuilder._collect_implied_values  (minighidra/arm_print.py:3208)
   0.176s self    0.250s cum      228,322 calls  _enqueue  (minighidra/arm_infer.py:3638)

### TOP por CUMULATIVE (incluye callees) - suma 6 corpus
   0.020s self   33.946s cum          330 calls  Analyzer.print_function  (minighidra/analysis.py:2553)
   0.190s self   20.205s cum          327 calls  ArmArtifactsBuilder.__init__  (minighidra/arm_print.py:1175)
   0.149s self    9.501s cum          327 calls  ArmArtifactsBuilder.build  (minighidra/arm_print.py:28433)
   0.027s self    5.504s cum          340 calls  Analyzer.ssa  (minighidra/analysis.py:2824)
   0.027s self    4.529s cum          340 calls  infer_arm_signature  (minighidra/arm_infer.py:495)
   1.320s self    4.479s cum      117,851 calls  ArmArtifactsBuilder._local_decl_type  (minighidra/arm_print.py:30617)
   0.005s self    4.150s cum          340 calls  SSAHeritage.build  (minighidra/ssa.py:420)
   0.464s self    4.148s cum      118,002 calls  ArmArtifactsBuilder._operation_expr  (minighidra/arm_print.py:8756)
   0.232s self    3.942s cum      278,529 calls  ArmArtifactsBuilder._resolve_alias  (minighidra/arm_print.py:6393)
   0.273s self    3.906s cum      111,813 calls  ArmArtifactsBuilder._pieces_expr  (minighidra/arm_print.py:8090)
   0.137s self    3.845s cum      155,885 calls  ArmArtifactsBuilder._operand_expr  (minighidra/arm_print.py:8063)
   0.073s self    3.830s cum          327 calls  ArmArtifactsBuilder._local_declarations  (minighidra/arm_print.py:31986)
   0.060s self    3.774s cum          327 calls  ArmArtifactsBuilder._apply_implied_size_cap  (minighidra/arm_print.py:3806)
   0.003s self    3.686s cum          327 calls  PrintC.doc_function  (minighidra/printc.py:624)
   0.412s self    3.581s cum      177,862 calls  ArmArtifactsBuilder._value_ref  (minighidra/arm_print.py:7915)
   0.093s self    3.318s cum       74,588 calls  ArmArtifactsBuilder._assign_local_display  (minighidra/arm_print.py:6479)
   0.082s self    3.219s cum       74,564 calls  ArmArtifactsBuilder._local_kind  (minighidra/arm_print.py:31026)
   0.150s self    3.177s cum          334 calls  _integer_register_parameters  (minighidra/arm_infer.py:1392)
   0.517s self    3.072s cum      111,726 calls  ArmArtifactsBuilder._folded_pieces  (minighidra/arm_print.py:8172)
   0.008s self    2.933s cum          654 calls  PrintC._emit_function_body  (minighidra/printc.py:652)
   0.002s self    2.388s cum          654 calls  PrintC.emit_block_graph  (minighidra/printc.py:2394)
   0.007s self    2.376s cum        4,144 calls  PrintC.emit_block  (minighidra/printc.py:2358)
   0.024s self    2.105s cum        2,656 calls  PrintC.emit_block_basic  (minighidra/printc.py:2482)
   0.565s self    2.046s cum      180,077 calls  EmitPrettyPrint.scan  (minighidra/emit.py:1518)
   0.553s self    2.030s cum          340 calls  SSAHeritage._rename  (minighidra/ssa.py:1889)
   0.255s self    2.004s cum          327 calls  ArmArtifactsBuilder._rename_phi_groups  (minighidra/arm_print.py:6909)
   0.007s self    1.953s cum          818 calls  PrintC.emit_block_ls  (minighidra/printc.py:2903)
   0.032s self    1.906s cum        5,741 calls  ArmArtifactsBuilder._render_expr  (minighidra/arm_print.py:9607)
   0.012s self    1.825s cum        4,010 calls  PrintC.emit_statement  (minighidra/printc.py:2273)
   0.005s self    1.589s cum          327 calls  _probe_goto_targets  (minighidra/printc.py:3792)
   0.218s self    1.587s cum      654,712 calls  ArmArtifactsBuilder._producer_signedness  (minighidra/arm_print.py:30315)
   0.026s self    1.567s cum       20,933 calls  ArmArtifactsBuilder._operation_lines  (minighidra/arm_print.py:13869)
   0.011s self    1.564s cum          374 calls  PrintC.emit_block_if  (minighidra/printc.py:2989)
   0.344s self    1.526s cum      602,340 calls  ArmArtifactsBuilder._producer_signedness_compute  (minighidra/arm_print.py:30328)
   0.109s self    1.503s cum       21,371 calls  ArmArtifactsBuilder._variable_type_map  (minighidra/arm_print.py:15609)

### POR CLASS (self time)
  12.655s self  108.937s cum   10,036,923 calls  arm_print.py::ArmArtifactsBuilder
   3.282s self   17.724s cum    2,655,145 calls  arm_infer.py::(module)
   2.282s self   13.145s cum    1,609,528 calls  ssa.py::SSAHeritage
   1.541s self    7.692s cum      870,440 calls  emit.py::EmitPrettyPrint
   0.986s self    1.097s cum    6,867,296 calls  ssa.py::SSAFunction
   0.841s self    0.908s cum    2,265,746 calls  emit.py::TokenSplit
   0.688s self    1.466s cum      417,568 calls  arm_decompiler.py::_ArmRenderer
   0.514s self    1.181s cum    1,914,548 calls  emit.py::CircularQueue
   0.379s self    3.703s cum      159,478 calls  sleigh.py::SleighTranslator
   0.353s self    0.620s cum      366,626 calls  decompiler.py::(module)
   0.283s self    4.007s cum      197,839 calls  printlanguage.py::PrintLanguage
   0.272s self   26.651s cum      111,947 calls  printc.py::PrintC
   0.223s self    0.335s cum      246,649 calls  abi.py::(module)
   0.162s self    0.416s cum      237,418 calls  printlanguage_rpn.py::RpnTokenStack
   0.142s self    2.175s cum       51,507 calls  decompiler.py::SemanticDecompiler
   0.112s self    1.050s cum       58,804 calls  printlanguage_rpn.py::PrintLanguageRpn
   0.107s self    0.217s cum      300,510 calls  emit.py::EmitNoMarkup
   0.103s self    0.257s cum      286,521 calls  arm_print.py::(module)
   0.072s self    1.824s cum       24,849 calls  printc.py::(module)
   0.065s self    0.183s cum       25,583 calls  c_ast.py::(module)

### POR MODULO (self time)
  12.758s  arm_print.py
   3.379s  ssa.py
   3.295s  arm_infer.py
   3.035s  emit.py
   0.688s  arm_decompiler.py
   0.495s  decompiler.py
   0.436s  sleigh.py
   0.364s  printc.py
   0.309s  printlanguage.py
   0.274s  printlanguage_rpn.py
   0.226s  abi.py
   0.159s  printdoc.py
   0.144s  block.py
   0.099s  c_ast.py
   0.071s  collapse.py
   0.053s  analysis.py
   0.027s  model.py
   0.025s  typesys.py
   0.024s  arm_abi.py
   0.012s  tracedag.py
   0.004s  paramid.py
   0.001s  prototype.py
   0.001s  arm_backend.py

### TOP-15 SELF POR CORPUS
-- arm32 (3.69s self)
     0.327s self   0.620s cum         155 calls  arm_infer.py:3596 _offset_zero_access
     0.147s self   0.458s cum          68 calls  ssa.py:1889 SSAHeritage._rename
     0.112s self   0.367s cum      14,214 calls  arm_print.py:30617 ArmArtifactsBuilder._local_decl_type
     0.095s self   0.157s cum      31,893 calls  arm_print.py:6548 ArmArtifactsBuilder._flow_param_name
     0.092s self   0.336s cum      28,880 calls  emit.py:1518 EmitPrettyPrint.scan
     0.091s self   0.130s cum     112,148 calls  arm_infer.py:3638 _enqueue
     0.071s self   0.072s cum     588,384 calls  ssa.py:242 SSAFunction.value
     0.060s self   0.144s cum          88 calls  arm_infer.py:4662 _live_read_value_ids
     0.056s self   0.072s cum      12,686 calls  sleigh.py:205 SleighTranslator._convert_varnode
     0.055s self   0.201s cum       3,307 calls  emit.py:1503 EmitPrettyPrint.advanceleft
     0.054s self   0.121s cum      28,880 calls  emit.py:1421 EmitPrettyPrint._print_token
     0.050s self   0.057s cum         156 calls  arm_print.py:1958 ArmArtifactsBuilder._resolve_slot_type
     0.045s self   0.045s cum      69,680 calls  emit.py:922 TokenSplit.__init__
     0.044s self   0.096s cum      28,305 calls  arm_print.py:28421 ArmArtifactsBuilder._artifacts_convention
     0.043s self   0.071s cum      94,785 calls  ssa.py:1135 <genexpr> @1135
-- be (7.43s self)
     0.591s self   2.141s cum      47,068 calls  arm_print.py:30617 ArmArtifactsBuilder._local_decl_type
     0.359s self   0.787s cum     108,555 calls  arm_print.py:30349 ArmArtifactsBuilder._producer_signedness_compute_body
     0.281s self   0.282s cum   2,380,786 calls  ssa.py:242 SSAFunction.value
     0.225s self   1.359s cum      50,174 calls  arm_print.py:8172 ArmArtifactsBuilder._folded_pieces
     0.209s self   1.784s cum      93,233 calls  arm_print.py:7915 ArmArtifactsBuilder._value_ref
     0.193s self   2.060s cum      50,393 calls  arm_print.py:8756 ArmArtifactsBuilder._operation_expr
     0.166s self   0.804s cum     297,007 calls  arm_print.py:30328 ArmArtifactsBuilder._producer_signedness_compute
     0.144s self   0.209s cum      49,059 calls  arm_print.py:6548 ArmArtifactsBuilder._flow_param_name
     0.137s self   0.304s cum      94,743 calls  arm_print.py:28421 ArmArtifactsBuilder._artifacts_convention
     0.131s self   1.913s cum      50,157 calls  arm_print.py:8090 ArmArtifactsBuilder._pieces_expr
     0.129s self   0.167s cum      68,770 calls  arm_print.py:10046 ArmArtifactsBuilder._lane_root_offset
     0.128s self   0.172s cum      52,010 calls  arm_print.py:6458 <genexpr> @6458
     0.118s self   0.427s cum      37,758 calls  emit.py:1518 EmitPrettyPrint.scan
     0.109s self   0.825s cum     334,503 calls  arm_print.py:30315 ArmArtifactsBuilder._producer_signedness
     0.108s self   0.153s cum      38,974 calls  arm_print.py:7172 ArmArtifactsBuilder._mt_roots
-- o0 (2.75s self)
     0.170s self   0.336s cum     272,480 calls  arm_infer.py:1149 trace_value
     0.162s self   0.185s cum          47 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.100s self   0.338s cum      30,363 calls  arm_infer.py:1182 trace_operand
     0.082s self   0.083s cum     698,841 calls  ssa.py:242 SSAFunction.value
     0.080s self   0.293s cum          47 calls  ssa.py:1889 SSAHeritage._rename
     0.075s self   0.273s cum      12,253 calls  arm_print.py:30617 ArmArtifactsBuilder._local_decl_type
     0.068s self   0.093s cum      81,906 calls  ssa.py:1135 <genexpr> @1135
     0.056s self   0.194s cum         173 calls  arm_infer.py:3918 _value_is_unsigned
     0.052s self   0.193s cum      15,493 calls  emit.py:1518 EmitPrettyPrint.scan
     0.041s self   0.058s cum      14,638 calls  arm_print.py:7172 ArmArtifactsBuilder._mt_roots
     0.038s self   0.095s cum         224 calls  arm_infer.py:1252 _slot_reaching_stores
     0.037s self   0.081s cum      24,133 calls  arm_print.py:28421 ArmArtifactsBuilder._artifacts_convention
     0.035s self   0.086s cum          47 calls  arm_infer.py:4662 _live_read_value_ids
     0.033s self   0.117s cum       1,845 calls  emit.py:1503 EmitPrettyPrint.advanceleft
     0.031s self   0.144s cum          47 calls  ssa.py:1200 SSAHeritage._collect_use_def
-- o3 (4.97s self)
     0.229s self   0.745s cum      14,969 calls  arm_print.py:30617 ArmArtifactsBuilder._local_decl_type
     0.182s self   0.183s cum   1,685,637 calls  ssa.py:242 SSAFunction.value
     0.170s self   1.193s cum      43,582 calls  arm_print.py:8756 ArmArtifactsBuilder._operation_expr
     0.157s self   0.997s cum      37,785 calls  arm_print.py:8172 ArmArtifactsBuilder._folded_pieces
     0.137s self   1.110s cum      62,868 calls  arm_print.py:7915 ArmArtifactsBuilder._value_ref
     0.135s self   0.176s cum      77,944 calls  arm_print.py:10046 ArmArtifactsBuilder._lane_root_offset
     0.128s self   0.291s cum      60,039 calls  arm_print.py:30349 ArmArtifactsBuilder._producer_signedness_compute_body
     0.116s self   0.136s cum          48 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.110s self   0.159s cum      40,514 calls  arm_print.py:6548 ArmArtifactsBuilder._flow_param_name
     0.103s self   0.374s cum      35,114 calls  emit.py:1518 EmitPrettyPrint.scan
     0.087s self   1.221s cum      37,884 calls  arm_print.py:8090 ArmArtifactsBuilder._pieces_expr
     0.086s self   0.122s cum      33,908 calls  arm_print.py:7172 ArmArtifactsBuilder._mt_roots
     0.072s self   0.265s cum          52 calls  ssa.py:1889 SSAHeritage._rename
     0.071s self   0.210s cum         106 calls  arm_infer.py:3918 _value_is_unsigned
     0.065s self   0.130s cum          52 calls  ssa.py:1200 SSAHeritage._collect_use_def
-- pe (3.70s self)
     0.222s self   0.648s cum      16,518 calls  arm_print.py:30617 ArmArtifactsBuilder._local_decl_type
     0.112s self   0.404s cum      34,102 calls  emit.py:1518 EmitPrettyPrint.scan
     0.110s self   0.159s cum      37,119 calls  arm_print.py:6548 ArmArtifactsBuilder._flow_param_name
     0.102s self   0.102s cum     845,608 calls  ssa.py:242 SSAFunction.value
     0.095s self   0.117s cum          48 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.087s self   0.088s cum      62,902 calls  emit.py:922 TokenSplit.__init__
     0.077s self   0.180s cum      36,983 calls  arm_print.py:30349 ArmArtifactsBuilder._producer_signedness_compute_body
     0.077s self   0.325s cum          53 calls  ssa.py:1889 SSAHeritage._rename
     0.075s self   0.106s cum      25,496 calls  arm_print.py:7172 ArmArtifactsBuilder._mt_roots
     0.067s self   0.240s cum       3,715 calls  emit.py:1503 EmitPrettyPrint.advanceleft
     0.062s self   0.143s cum      34,102 calls  emit.py:1421 EmitPrettyPrint._print_token
     0.051s self   0.114s cum      33,884 calls  arm_print.py:28421 ArmArtifactsBuilder._artifacts_convention
     0.050s self   0.073s cum       9,327 calls  arm_infer.py:3940 _reaches
     0.048s self   0.397s cum          48 calls  arm_print.py:6909 ArmArtifactsBuilder._rename_phi_groups
     0.046s self   0.062s cum      17,973 calls  arm_print.py:6458 <genexpr> @6458
-- thumb (3.33s self)
     0.293s self   0.555s cum         155 calls  arm_infer.py:3596 _offset_zero_access
     0.108s self   0.109s cum      69,530 calls  emit.py:922 TokenSplit.__init__
     0.093s self   0.376s cum          68 calls  ssa.py:1889 SSAHeritage._rename
     0.091s self   0.305s cum      12,829 calls  arm_print.py:30617 ArmArtifactsBuilder._local_decl_type
     0.087s self   0.312s cum      28,730 calls  emit.py:1518 EmitPrettyPrint.scan
     0.082s self   0.117s cum     112,094 calls  arm_infer.py:3638 _enqueue
     0.066s self   0.067s cum     595,638 calls  ssa.py:242 SSAFunction.value
     0.058s self   0.118s cum      20,976 calls  ssa.py:1128 _locations_for_varnode @1128
     0.052s self   0.122s cum          88 calls  arm_infer.py:4662 _live_read_value_ids
     0.051s self   0.185s cum       3,291 calls  emit.py:1503 EmitPrettyPrint.advanceleft
     0.049s self   0.110s cum      28,730 calls  emit.py:1421 EmitPrettyPrint._print_token
     0.044s self   0.068s cum      15,525 calls  arm_print.py:6548 ArmArtifactsBuilder._flow_param_name
     0.042s self   0.058s cum      14,568 calls  arm_print.py:7172 ArmArtifactsBuilder._mt_roots
     0.036s self   0.080s cum      25,777 calls  arm_print.py:28421 ArmArtifactsBuilder._artifacts_convention
     0.035s self   0.060s cum      86,598 calls  ssa.py:1135 <genexpr> @1135
