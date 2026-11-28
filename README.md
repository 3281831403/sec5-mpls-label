sec5-mpls-label
================

边缘路由器接入标签转发后，一条超深标签栈把报文送进了错误的转发路径，另一个保留标签又被当成普通标签转发出去：契约要求标签栈按每项四字节的大端序解码，每项依次是二十位标签、三位流量类别、一位栈底标志和八位 TTL；解析接受字节串、字节数组、内存视图以及十六进制文本，空载荷或长度不是四的正整数倍必须报错，错误文本恰好是 stack length must be a positive multiple of 4，且不得回显载荷内容，非字节类输入报类型错误。校验返回排序后的问题列表：空栈返回 stack-empty；深度低于下限报 stack-too-shallow，超过上限报 stack-too-deep，默认上限为 8、下限为 1，可经策略的 max_depth 与 min_depth 覆盖；零到十五为保留标签，默认每条报 reserved-label 加冒号加数值，策略 allow_reserved 为真时放行；同一标签值在一次栈里重复出现报 duplicate-label 加冒号加数值；非末项的栈底标志为真报 unexpected-bottom-of-stack，默认末项栈底标志为假报 missing-bottom-of-stack，策略 require_bottom 为假时不再要求末项；流量类别超出零到七报 bad-tc。转发取栈顶查表，表值为空表示弹出栈顶，未知标签必须报错且错误文本恰好是 unknown label，不得回显标签值或栈内容；表值超出二十位范围报 bad out label，表值落在零到十五报 reserved out label；转发返回新栈，不得改动入参。TTL 检查只接受一到二百五十五的整数，零与负数拒绝，超过二百五十五报 ttl out of range，通过时原样返回该值。批量校验逐条解析、逐条校验，各条问题列表互不共享，批内结果与逐条调用完全一致。不变量：同一栈重复校验结果相同；校验不修改输入；转发不修改输入；批量结果逐条独立。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |