# Desglose de rendimiento por def/class (cProfile, suma 6 corpus)

Generado: 2027-01-01, sobre commit 0d83812a (inc.228).
Metodo: cProfile por corpus (un proceso por corpus), print_function de las
324 funciones; self-time = tiempo en el propio cuerpo de la def.
Nota: cProfile infla ~3-4x; usar para proporciones y conteos, no absolutos.

== arm32: self-time(minighidra)=4.86s
== be: self-time(minighidra)=9.90s
== o0: self-time(minighidra)=7.73s
== o3: self-time(minighidra)=8.05s
== pe: self-time(minighidra)=5.08s
== thumb: self-time(minighidra)=4.80s

### TOP por SELF TIME (tottime) - suma 6 corpus
   2.682s self    3.848s cum   11,091,076 calls  SSAFunction.value  (minighidra/ssa.py:239)
   2.638s self    3.817s cum      210,802 calls  _output_has_semantic_use  (minighidra/arm_infer.py:3670)
   2.390s self    5.555s cum    3,611,079 calls  trace_value  (minighidra/arm_infer.py:1132)
   1.857s self    3.307s cum    1,116,798 calls  ArmArtifactsBuilder._producer_signedness_compute  (minighidra/arm_print.py:30263)
   1.600s self   11.115s cum          334 calls  _integer_register_parameters  (minighidra/arm_infer.py:1375)
   1.457s self    1.966s cum        5,549 calls  _value_users  (minighidra/arm_infer.py:3656)
   1.425s self    5.584s cum      444,222 calls  trace_operand  (minighidra/arm_infer.py:1165)
   1.163s self    1.173s cum   11,091,416 calls  value_by_id @222  (minighidra/ssa.py:222)
   1.153s self    6.679s cum      117,851 calls  ArmArtifactsBuilder._local_decl_type  (minighidra/arm_print.py:30530)
   0.705s self    1.316s cum          993 calls  _offset_zero_access  (minighidra/arm_infer.py:3551)
   0.612s self    0.946s cum      177,813 calls  ArmArtifactsBuilder._flow_param_name  (minighidra/arm_print.py:6515)
   0.587s self    2.118s cum      180,077 calls  EmitPrettyPrint.scan  (minighidra/emit.py:1518)
   0.579s self    2.196s cum          340 calls  SSAHeritage._rename  (minighidra/ssa.py:1881)
   0.537s self    4.698s cum      111,726 calls  ArmArtifactsBuilder._folded_pieces  (minighidra/arm_print.py:8126)
   0.476s self    3.420s cum    1,169,170 calls  ArmArtifactsBuilder._producer_signedness  (minighidra/arm_print.py:30248)
   0.451s self    0.562s cum          327 calls  _ArmRenderer._prepare_names  (minighidra/arm_decompiler.py:129)
   0.450s self    0.650s cum       47,150 calls  ArmArtifactsBuilder.reaches  (minighidra/arm_print.py:16157)
   0.439s self    6.510s cum      118,002 calls  ArmArtifactsBuilder._operation_expr  (minighidra/arm_print.py:8710)
   0.420s self    5.164s cum      177,862 calls  ArmArtifactsBuilder._value_ref  (minighidra/arm_print.py:7869)
   0.418s self    0.681s cum      143,315 calls  ArmArtifactsBuilder._mt_roots  (minighidra/arm_print.py:7126)
   0.381s self    0.841s cum      241,353 calls  ArmArtifactsBuilder._artifacts_convention  (minighidra/arm_print.py:28354)
   0.349s self    1.261s cum       20,022 calls  EmitPrettyPrint.advanceleft  (minighidra/emit.py:1503)
   0.333s self    0.335s cum      376,277 calls  TokenSplit.__init__  (minighidra/emit.py:922)
   0.333s self    0.418s cum      124,952 calls  <genexpr> @30584  (minighidra/arm_print.py:30584)
   0.327s self    0.750s cum      180,077 calls  EmitPrettyPrint._print_token  (minighidra/emit.py:1421)
   0.318s self    0.490s cum      168,116 calls  ArmArtifactsBuilder._lane_root_offset  (minighidra/arm_print.py:10000)
   0.288s self    0.761s cum          374 calls  _live_read_value_ids  (minighidra/arm_infer.py:4555)
   0.282s self    5.559s cum      111,813 calls  ArmArtifactsBuilder._pieces_expr  (minighidra/arm_print.py:8044)
   0.278s self    2.457s cum          327 calls  ArmArtifactsBuilder._rename_phi_groups  (minighidra/arm_print.py:6863)
   0.270s self    0.361s cum      122,251 calls  <genexpr> @6436  (minighidra/arm_print.py:6436)
   0.255s self    0.409s cum      501,966 calls  <genexpr> @1127  (minighidra/ssa.py:1127)
   0.253s self    6.150s cum      278,529 calls  ArmArtifactsBuilder._resolve_alias  (minighidra/arm_print.py:6371)
   0.241s self    0.352s cum       39,726 calls  _reaches  (minighidra/arm_infer.py:3833)
   0.223s self    5.146s cum          763 calls  _value_is_unsigned  (minighidra/arm_infer.py:3811)
   0.222s self    0.333s cum      242,363 calls  calling_convention_for  (minighidra/abi.py:381)

### TOP por CUMULATIVE (incluye callees) - suma 6 corpus
   0.021s self   51.187s cum          330 calls  Analyzer.print_function  (minighidra/analysis.py:2553)
   0.154s self   33.410s cum          327 calls  ArmArtifactsBuilder.__init__  (minighidra/arm_print.py:1157)
   0.032s self   14.521s cum          340 calls  infer_arm_signature  (minighidra/arm_infer.py:494)
   0.160s self   13.392s cum          327 calls  ArmArtifactsBuilder.build  (minighidra/arm_print.py:28366)
   1.600s self   11.115s cum          334 calls  _integer_register_parameters  (minighidra/arm_infer.py:1375)
   1.153s self    6.679s cum      117,851 calls  ArmArtifactsBuilder._local_decl_type  (minighidra/arm_print.py:30530)
   0.439s self    6.510s cum      118,002 calls  ArmArtifactsBuilder._operation_expr  (minighidra/arm_print.py:8710)
   0.253s self    6.150s cum      278,529 calls  ArmArtifactsBuilder._resolve_alias  (minighidra/arm_print.py:6371)
   0.080s self    6.012s cum          327 calls  ArmArtifactsBuilder._local_declarations  (minighidra/arm_print.py:31916)
   0.029s self    5.721s cum          340 calls  Analyzer.ssa  (minighidra/analysis.py:2824)
   0.011s self    5.596s cum        9,934 calls  _entry_sp_offset  (minighidra/arm_infer.py:1118)
   1.425s self    5.584s cum      444,222 calls  trace_operand  (minighidra/arm_infer.py:1165)
   0.282s self    5.559s cum      111,813 calls  ArmArtifactsBuilder._pieces_expr  (minighidra/arm_print.py:8044)
   2.390s self    5.555s cum    3,611,079 calls  trace_value  (minighidra/arm_infer.py:1132)
   0.064s self    5.498s cum          327 calls  ArmArtifactsBuilder._apply_implied_size_cap  (minighidra/arm_print.py:3784)
   0.140s self    5.483s cum      155,885 calls  ArmArtifactsBuilder._operand_expr  (minighidra/arm_print.py:8017)
   0.107s self    5.433s cum       74,588 calls  ArmArtifactsBuilder._assign_local_display  (minighidra/arm_print.py:6457)
   0.120s self    5.318s cum       74,564 calls  ArmArtifactsBuilder._local_kind  (minighidra/arm_print.py:30942)
   0.420s self    5.164s cum      177,862 calls  ArmArtifactsBuilder._value_ref  (minighidra/arm_print.py:7869)
   0.223s self    5.146s cum          763 calls  _value_is_unsigned  (minighidra/arm_infer.py:3811)
   0.537s self    4.698s cum      111,726 calls  ArmArtifactsBuilder._folded_pieces  (minighidra/arm_print.py:8126)
   0.006s self    4.258s cum          340 calls  SSAHeritage.build  (minighidra/ssa.py:412)
   2.682s self    3.848s cum   11,091,076 calls  SSAFunction.value  (minighidra/ssa.py:239)
   2.638s self    3.817s cum      210,802 calls  _output_has_semantic_use  (minighidra/arm_infer.py:3670)
   0.004s self    3.793s cum          327 calls  PrintC.doc_function  (minighidra/printc.py:624)
   0.012s self    3.493s cum        6,252 calls  _slot_load_key  (minighidra/arm_infer.py:1179)
   0.476s self    3.420s cum    1,169,170 calls  ArmArtifactsBuilder._producer_signedness  (minighidra/arm_print.py:30248)
   1.857s self    3.307s cum    1,116,798 calls  ArmArtifactsBuilder._producer_signedness_compute  (minighidra/arm_print.py:30263)
   0.085s self    3.053s cum        1,093 calls  _slot_reaching_stores  (minighidra/arm_infer.py:1235)
   0.008s self    3.004s cum          654 calls  PrintC._emit_function_body  (minighidra/printc.py:652)
   0.082s self    2.667s cum        2,313 calls  _user_opcodes  (minighidra/arm_infer.py:3744)
   0.002s self    2.478s cum          654 calls  PrintC.emit_block_graph  (minighidra/printc.py:2394)
   0.007s self    2.465s cum        4,144 calls  PrintC.emit_block  (minighidra/printc.py:2358)
   0.278s self    2.457s cum          327 calls  ArmArtifactsBuilder._rename_phi_groups  (minighidra/arm_print.py:6863)
   0.030s self    2.444s cum       59,426 calls  ArmArtifactsBuilder._mark_explicit_unsigned  (minighidra/arm_print.py:8462)

### POR CLASS (self time)
  14.883s self  167.245s cum   10,753,706 calls  arm_print.py::ArmArtifactsBuilder
  12.296s self   75.222s cum    6,624,913 calls  arm_infer.py::(module)
   4.053s self    5.330s cum   22,254,220 calls  ssa.py::SSAFunction
   2.395s self   13.659s cum    1,609,528 calls  ssa.py::SSAHeritage
   1.598s self    7.943s cum      870,440 calls  emit.py::EmitPrettyPrint
   0.836s self    0.906s cum    2,265,746 calls  emit.py::TokenSplit
   0.634s self    1.362s cum      417,568 calls  arm_decompiler.py::_ArmRenderer
   0.537s self    1.162s cum    1,914,548 calls  emit.py::CircularQueue
   0.370s self    3.956s cum      159,478 calls  sleigh.py::SleighTranslator
   0.333s self    0.575s cum      366,626 calls  decompiler.py::(module)
   0.298s self    4.126s cum      197,839 calls  printlanguage.py::PrintLanguage
   0.283s self   27.502s cum      111,947 calls  printc.py::PrintC
   0.233s self    0.357s cum      246,649 calls  abi.py::(module)
   0.169s self    0.433s cum      237,418 calls  printlanguage_rpn.py::RpnTokenStack
   0.149s self    2.287s cum       51,507 calls  decompiler.py::SemanticDecompiler
   0.119s self    1.108s cum       58,804 calls  printlanguage_rpn.py::PrintLanguageRpn
   0.113s self    0.227s cum      300,510 calls  emit.py::EmitNoMarkup
   0.112s self    0.276s cum      286,521 calls  arm_print.py::(module)
   0.074s self    1.853s cum       24,849 calls  printc.py::(module)
   0.068s self    0.457s cum       37,063 calls  collapse.py::CollapseStructure

### POR MODULO (self time)
  14.995s  arm_print.py
  12.310s  arm_infer.py
   6.565s  ssa.py
   3.117s  emit.py
   0.634s  arm_decompiler.py
   0.482s  decompiler.py
   0.440s  sleigh.py
   0.378s  printc.py
   0.325s  printlanguage.py
   0.288s  printlanguage_rpn.py
   0.236s  abi.py
   0.167s  printdoc.py
   0.151s  block.py
   0.105s  c_ast.py
   0.076s  collapse.py
   0.056s  analysis.py
   0.028s  model.py
   0.027s  typesys.py
   0.026s  arm_abi.py
   0.013s  tracedag.py
   0.004s  paramid.py
   0.001s  prototype.py
   0.001s  arm_backend.py

### TOP-15 SELF POR CORPUS
-- arm32 (4.86s self)
     0.320s self   0.605s cum         155 calls  arm_infer.py:3551 _offset_zero_access
     0.279s self   0.489s cum     158,811 calls  arm_print.py:30263 ArmArtifactsBuilder._producer_signedness_compute
     0.231s self   0.334s cum     929,767 calls  ssa.py:239 SSAFunction.value
     0.214s self   0.285s cum       1,205 calls  arm_infer.py:3656 _value_users
     0.120s self   0.175s cum      31,806 calls  arm_infer.py:3670 _output_has_semantic_use
     0.117s self   0.828s cum      14,214 calls  arm_print.py:30530 ArmArtifactsBuilder._local_decl_type
     0.116s self   0.453s cum          68 calls  ssa.py:1881 SSAHeritage._rename
     0.110s self   0.242s cum     142,835 calls  arm_infer.py:1132 trace_value
     0.110s self   0.186s cum      31,893 calls  arm_print.py:6515 ArmArtifactsBuilder._flow_param_name
     0.102s self   0.104s cum     929,835 calls  ssa.py:222 value_by_id @222
     0.099s self   0.353s cum      28,880 calls  emit.py:1518 EmitPrettyPrint.scan
     0.088s self   0.125s cum     112,148 calls  arm_infer.py:3587 _enqueue
     0.069s self   0.505s cum     160,919 calls  arm_print.py:30248 ArmArtifactsBuilder._producer_signedness
     0.058s self   0.155s cum          88 calls  arm_infer.py:4555 _live_read_value_ids
     0.058s self   0.210s cum       3,307 calls  emit.py:1503 EmitPrettyPrint.advanceleft
-- be (9.90s self)
     0.850s self   1.221s cum      47,121 calls  arm_infer.py:3670 _output_has_semantic_use
     0.601s self   0.862s cum   2,561,666 calls  ssa.py:239 SSAFunction.value
     0.516s self   0.935s cum     332,536 calls  arm_print.py:30263 ArmArtifactsBuilder._producer_signedness_compute
     0.511s self   1.690s cum          50 calls  arm_infer.py:1375 _integer_register_parameters
     0.462s self   2.356s cum      47,068 calls  arm_print.py:30530 ArmArtifactsBuilder._local_decl_type
     0.337s self   0.438s cum         685 calls  arm_infer.py:3656 _value_users
     0.260s self   0.262s cum   2,561,718 calls  ssa.py:222 value_by_id @222
     0.224s self   1.815s cum      50,174 calls  arm_print.py:8126 ArmArtifactsBuilder._folded_pieces
     0.204s self   2.216s cum      93,233 calls  arm_print.py:7869 ArmArtifactsBuilder._value_ref
     0.190s self   2.854s cum      50,393 calls  arm_print.py:8710 ArmArtifactsBuilder._operation_expr
     0.157s self   0.245s cum      49,059 calls  arm_print.py:6515 ArmArtifactsBuilder._flow_param_name
     0.151s self   0.189s cum      50,663 calls  arm_print.py:30584 <genexpr> @30584
     0.143s self   0.971s cum     370,032 calls  arm_print.py:30248 ArmArtifactsBuilder._producer_signedness
     0.135s self   0.302s cum      94,743 calls  arm_print.py:28354 ArmArtifactsBuilder._artifacts_convention
     0.130s self   2.372s cum      50,157 calls  arm_print.py:8044 ArmArtifactsBuilder._pieces_expr
-- o0 (7.73s self)
     2.011s self   4.649s cum   3,070,674 calls  arm_infer.py:1132 trace_value
     1.161s self   4.671s cum     342,404 calls  arm_infer.py:1165 trace_operand
     0.915s self   1.300s cum   3,766,857 calls  ssa.py:239 SSAFunction.value
     0.384s self   0.385s cum   3,766,904 calls  ssa.py:222 value_by_id @222
     0.289s self   0.504s cum     168,240 calls  arm_print.py:30263 ArmArtifactsBuilder._producer_signedness_compute
     0.207s self   4.147s cum          47 calls  arm_infer.py:1375 _integer_register_parameters
     0.176s self   0.256s cum         907 calls  arm_infer.py:3656 _value_users
     0.136s self   0.136s cum     666,358 calls  arm_infer.py:1126 const_of
     0.098s self   0.121s cum          47 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.087s self   0.761s cum      12,253 calls  arm_print.py:30530 ArmArtifactsBuilder._local_decl_type
     0.083s self   0.310s cum          47 calls  ssa.py:1881 SSAHeritage._rename
     0.069s self   0.070s cum      43,693 calls  emit.py:922 TokenSplit.__init__
     0.068s self   0.518s cum     168,330 calls  arm_print.py:30248 ArmArtifactsBuilder._producer_signedness
     0.059s self   2.206s cum         173 calls  arm_infer.py:3811 _value_is_unsigned
     0.054s self   0.080s cum      26,215 calls  arm_infer.py:3670 _output_has_semantic_use
-- o3 (8.05s self)
     0.966s self   1.409s cum      48,081 calls  arm_infer.py:3670 _output_has_semantic_use
     0.452s self   0.657s cum   1,873,600 calls  ssa.py:239 SSAFunction.value
     0.433s self   1.503s cum          50 calls  arm_infer.py:1375 _integer_register_parameters
     0.316s self   0.568s cum     179,836 calls  arm_print.py:30263 ArmArtifactsBuilder._producer_signedness_compute
     0.294s self   0.407s cum         757 calls  arm_infer.py:3656 _value_users
     0.227s self   0.327s cum      19,115 calls  arm_print.py:16157 ArmArtifactsBuilder.reaches
     0.208s self   1.139s cum      14,969 calls  arm_print.py:30530 ArmArtifactsBuilder._local_decl_type
     0.205s self   0.206s cum   1,873,652 calls  ssa.py:222 value_by_id @222
     0.172s self   0.244s cum      40,514 calls  arm_print.py:6515 ArmArtifactsBuilder._flow_param_name
     0.172s self   1.877s cum      37,785 calls  arm_print.py:8126 ArmArtifactsBuilder._folded_pieces
     0.149s self   0.229s cum      77,944 calls  arm_print.py:10000 ArmArtifactsBuilder._lane_root_offset
     0.148s self   1.977s cum      62,868 calls  arm_print.py:7869 ArmArtifactsBuilder._value_ref
     0.143s self   2.333s cum      43,582 calls  arm_print.py:8710 ArmArtifactsBuilder._operation_expr
     0.121s self   0.143s cum          48 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.116s self   0.332s cum          52 calls  ssa.py:1881 SSAHeritage._rename
-- pe (5.08s self)
     0.531s self   0.760s cum      27,509 calls  arm_infer.py:3670 _output_has_semantic_use
     0.340s self   1.022s cum          51 calls  arm_infer.py:1375 _integer_register_parameters
     0.240s self   0.346s cum   1,005,638 calls  ssa.py:239 SSAFunction.value
     0.205s self   0.283s cum         788 calls  arm_infer.py:3656 _value_users
     0.193s self   0.344s cum     117,361 calls  arm_print.py:30263 ArmArtifactsBuilder._producer_signedness_compute
     0.178s self   0.834s cum      16,518 calls  arm_print.py:30530 ArmArtifactsBuilder._local_decl_type
     0.113s self   0.175s cum      37,119 calls  arm_print.py:6515 ArmArtifactsBuilder._flow_param_name
     0.106s self   0.108s cum   1,005,691 calls  ssa.py:222 value_by_id @222
     0.105s self   0.383s cum      34,102 calls  emit.py:1518 EmitPrettyPrint.scan
     0.091s self   0.112s cum          48 calls  arm_decompiler.py:129 _ArmRenderer._prepare_names
     0.075s self   0.122s cum      25,496 calls  arm_print.py:7126 ArmArtifactsBuilder._mt_roots
     0.070s self   0.297s cum          53 calls  ssa.py:1881 SSAHeritage._rename
     0.063s self   0.229s cum       3,715 calls  emit.py:1503 EmitPrettyPrint.advanceleft
     0.058s self   0.137s cum      34,102 calls  emit.py:1421 EmitPrettyPrint._print_token
     0.054s self   0.068s cum      17,927 calls  arm_print.py:30584 <genexpr> @30584
-- thumb (4.80s self)
     0.326s self   0.622s cum         155 calls  arm_infer.py:3551 _offset_zero_access
     0.265s self   0.468s cum     160,014 calls  arm_print.py:30263 ArmArtifactsBuilder._producer_signedness_compute
     0.242s self   0.349s cum     953,548 calls  ssa.py:239 SSAFunction.value
     0.231s self   0.298s cum       1,207 calls  arm_infer.py:3656 _value_users
     0.149s self   0.343s cum     212,846 calls  arm_infer.py:1132 trace_value
     0.117s self   0.171s cum      30,070 calls  arm_infer.py:3670 _output_has_semantic_use
     0.106s self   0.108s cum     953,616 calls  ssa.py:222 value_by_id @222
     0.103s self   0.383s cum          68 calls  ssa.py:1881 SSAHeritage._rename
     0.103s self   0.762s cum      12,829 calls  arm_print.py:30530 ArmArtifactsBuilder._local_decl_type
     0.099s self   0.360s cum      28,730 calls  emit.py:1518 EmitPrettyPrint.scan
     0.092s self   0.132s cum     112,094 calls  arm_infer.py:3587 _enqueue
     0.091s self   0.346s cum      45,562 calls  arm_infer.py:1165 trace_operand
     0.089s self   0.089s cum      69,530 calls  emit.py:922 TokenSplit.__init__
     0.071s self   0.482s cum     161,409 calls  arm_print.py:30248 ArmArtifactsBuilder._producer_signedness
     0.059s self   0.215s cum       3,291 calls  emit.py:1503 EmitPrettyPrint.advanceleft
