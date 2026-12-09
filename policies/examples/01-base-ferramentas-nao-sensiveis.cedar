// CENÁRIO: ponto de partida.
//
// Cedar nega tudo que nenhuma política permite. Esta política libera as
// ferramentas que NÃO estão na classe "sensitive" do firewall.yaml (no exemplo:
// read_email e fetch_url). As sensíveis (send_email, delete_file) só passam se
// outra política permitir explicitamente; veja 02 e 03.
//
// Por que por classe e não por nome: uma ferramenta nova que alguém adicione ao
// upstream e esqueça de classificar cai aqui e é liberada. Se você prefere o
// contrário (nova ferramenta = bloqueada até alguém decidir), troque por uma
// lista explícita:
//   permit(principal, action in [Action::"read_email", Action::"fetch_url"], resource);
@id("base-non-sensitive")
permit (principal, action, resource)
unless { action in Action::"class:sensitive" };
