package main

// Shell completion. Command names are fixed; target names and session ids
// are asked of the portal when Tab is pressed (`emsh __complete …`, three
// seconds at most, nothing printed on any failure).

import (
	"fmt"
	"strings"
)

func visibleNames() []string {
	var out []string
	for _, c := range commands {
		if !c.hidden {
			out = append(out, c.name)
		}
	}
	return out
}

// what a command's first argument is, for completion
var argKind = map[string]string{
	"ssh": "targets ssh", "connect": "targets ssh", "show": "targets", "info": "targets",
	"open": "targets", "files": "targets ssh", "request": "targets",
	"play": "sessions", "replay": "sessions", "commands": "sessions",
	"watch": "live", "join": "live", "kill": "live",
	"approve": "requests", "deny": "requests",
	"help": "commands",
}

func cmdCompletion(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: emsh completion bash|zsh|fish|powershell")
	}
	names := strings.Join(visibleNames(), " ")
	var cases strings.Builder
	switch args[0] {
	case "bash":
		for cmd, kind := range argKind {
			fmt.Fprintf(&cases, "    %s) _emsh_ask %s ;;\n", cmd, kind)
		}
		fmt.Printf(`# emsh completion for bash: add to ~/.bashrc
#   source <(emsh completion bash)
_emsh_ask() {
  if [ "$1" = commands ]; then COMPREPLY=($(compgen -W "%[1]s" -- "$cur")); return; fi
  local IFS=$'\n'
  COMPREPLY=($(compgen -W "$(emsh __complete "$@" 2>/dev/null)" -- "$cur"))
}
_emsh() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=($(compgen -W "%[1]s" -- "$cur")); return
  fi
  if [ "$COMP_CWORD" -eq 2 ]; then
  case "${COMP_WORDS[1]}" in
%[2]s    cp|scp) COMPREPLY=($(compgen -f -- "$cur")) ;;
  esac
  fi
}
complete -o default -F _emsh emsh
`, names, cases.String())
	case "zsh":
		for cmd, kind := range argKind {
			fmt.Fprintf(&cases, "      %s) _emsh_ask %s ;;\n", cmd, kind)
		}
		fmt.Printf(`#compdef emsh
# emsh completion for zsh: add to ~/.zshrc
#   source <(emsh completion zsh)
_emsh_ask() {
  if [[ $1 == commands ]]; then compadd -- %[1]s; return; fi
  local -a items
  items=("${(@f)$(emsh __complete "$@" 2>/dev/null)}")
  compadd -- $items
}
_emsh() {
  if (( CURRENT == 2 )); then
    compadd -- %[1]s
  elif (( CURRENT == 3 )); then
    case $words[2] in
%[2]s      cp|scp) _files ;;
    esac
  else
    _files
  fi
}
# Sourced, it registers itself; installed on $fpath as _emsh (Homebrew does
# that), zsh autoloads it as the completion function and it completes.
if [[ $funcstack[1] == _emsh ]]; then
  _emsh "$@"
else
  compdef _emsh emsh
fi
`, names, cases.String())
	case "fish":
		fmt.Println("# emsh completion for fish: emsh completion fish > ~/.config/fish/completions/emsh.fish")
		fmt.Println("complete -c emsh -f")
		for _, c := range commands {
			if c.hidden {
				continue
			}
			fmt.Printf("complete -c emsh -n '__fish_use_subcommand' -a %s -d %q\n", c.name, c.short)
		}
		for cmd, kind := range argKind {
			if kind == "commands" {
				fmt.Printf("complete -c emsh -n '__fish_seen_subcommand_from %s' -a %q\n", cmd, names)
				continue
			}
			fmt.Printf("complete -c emsh -n '__fish_seen_subcommand_from %s' -a '(emsh __complete %s 2>/dev/null)'\n", cmd, kind)
		}
	case "powershell", "pwsh":
		for cmd, kind := range argKind {
			fmt.Fprintf(&cases, "        '%s' { $kind = '%s' }\n", cmd, kind)
		}
		fmt.Printf(`# emsh completion for PowerShell: add to $PROFILE
#   emsh completion powershell | Out-String | Invoke-Expression
Register-ArgumentCompleter -Native -CommandName emsh -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $words = $commandAst.CommandElements | ForEach-Object { $_.ToString() }
    $n = $words.Count
    if ($wordToComplete -eq '') { $n = $n + 1 }
    $items = @()
    if ($n -le 2) {
        $items = '%[1]s' -split ' '
    } elseif ($n -eq 3) {
        $kind = ''
        switch ($words[1]) {
%[2]s        }
        if ($kind -eq 'commands') { $items = '%[1]s' -split ' ' }
        elseif ($kind -ne '') { $items = & emsh __complete ($kind -split ' ') 2>$null }
    }
    $items | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`, names, cases.String())
	default:
		return fmt.Errorf("emsh completes in bash, zsh, fish and powershell")
	}
	return nil
}
