# ATRI Dialogue Export

## 文件

- `atri_scn_export.py`
  - 主脚本。用于解析 SCN 并导出台词。
- `decrypt_xor_files.py`
  - 附加脚本。用于处理前面样本里的 PNG / WMV / SCN 外层 XOR。

## 使用流程

1. 用 GARbro 解包游戏资源。
2. 导出所有 `.scn` 文件。
3. 导出时选择 `没有加密`。
4. 运行主脚本：

```powershell
python .\atri_scn_export.py -i .\scn_dec -o .\output
```

导出合并文件：

```powershell
python .\atri_scn_export.py -i .\scn_dec -o .\output --single-file
```

## 输出格式

```text
【标题】
角色名：中文简体台词
```

无角色名时默认写为 `旁白`。

## 参数

- `-i, --input`：输入目录或单个文件
- `-o, --output`：输出目录
- `-l, --language`：`0=JP 1=EN 2=ZHS 3=ZHT`
- `--narrator`：默认角色名，默认 `旁白`
- `--single-file`：输出合并文件 `all_zh_text.txt`

## 支持正版

PC版游戏本体购买：[Steam](https://store.steampowered.com/app/1230140/ATRI_My_Dear_Moments/) | [DMM](https://dlsoft.dmm.com/detail/aniplex_0003/) | [DLsite](https://www.dlsite.com/soft/work/=/product_id/VJ014002.html)

## 参考仓库

https://github.com/UlyssesWu/FreeMote

https://github.com/morkt/GARbro

非常感谢以上仓库，没有它们就没有此项目

## 免责声明

- 本仓库不含有用于盗版游戏制作的代码。
- 游戏内容受到版权法律和国际公约的保护，任何未经授权的复制和公开传播均构成对原作者、开发商、发行商等的权利侵害。
- 解包内容仅用于个人欣赏，**严禁将解包内容用于任何商业和盈利活动。**
- 本仓库仅为示例代码，**未经全面测试，不保证完全可以运行！**
- 代码仅供相关技术的学习与交流，**不提供游戏本体及任何解包后的资源文件。**
- 本README已尽到劝导义务，任何由于不当使用解包内容带来的纠纷均由使用者自行承担。
- 如果您认为本仓库内容侵犯了您的权益，请联系leonxie118##gmail.com（##->@），我会配合您并立即删除相应内容。

