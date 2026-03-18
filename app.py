from flask import Flask, Blueprint, session, request, flash, redirect, url_for, render_template, jsonify
from flask_sqlalchemy import SQLAlchemy
import os
from dotenv import load_dotenv
import logging
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename
import re
import traceback
from sqlalchemy import inspect

# Carregar variáveis de ambiente
load_dotenv()

# Inicializar aplicação Flask
app = Flask(__name__)

# Configuração da chave secreta
app.secret_key = os.getenv('FLASK_SECRET_KEY')
if not app.secret_key:
    app.secret_key = 'chave_temporaria_para_teste_mude_isso_urgente'
    print("⚠️ AVISO: Usando chave secreta padrão. Configure FLASK_SECRET_KEY no .env!")

# Configurações de segurança da sessão
app.config.update(
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_COOKIE_NAME='sessionid',
    SESSION_REFRESH_EACH_REQUEST=True,
    TEMPLATES_AUTO_RELOAD=True
)

# Configuração do banco de dados SQLite
DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'BaseDB.db')
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DATABASE}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Configuração do logger
logging.basicConfig(
    filename='app_errors.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    encoding='utf-8'
)

# Definir o caminho do arquivo de senhas
SENHAS_FILE = os.path.join(os.path.dirname(__file__), "senhas.txt")

def log_error(message):
    logging.error(message)

# Inicializar SQLAlchemy
db = SQLAlchemy(app)

# Modelo para Kanban
class Kanban(db.Model):
    __tablename__ = 'Kanban'
    id = db.Column(db.Integer, primary_key=True)
    task_name = db.Column(db.Text, nullable=False)
    status = db.Column(db.Text, nullable=False)

# Modelo para Auditoria de Acesso
class AuditoriaAcesso(db.Model):
    __tablename__ = 'AuditoriaAcesso'
    id = db.Column(db.Integer, primary_key=True)
    usuario = db.Column(db.Text, nullable=False)
    tipo_acao = db.Column(db.Text, nullable=False)  # 'login' ou 'logout'
    ip = db.Column(db.Text)
    data_hora = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

# Funções de Autenticação
def ler_senhas():
    senhas = {}
    try:
        if not os.path.exists(SENHAS_FILE):
            with open(SENHAS_FILE, "w", encoding='utf-8') as f:
                f.write("")
        
        with open(SENHAS_FILE, "r", encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                    
                partes = line.split("%")
                
                if len(partes) >= 3:
                    usuario = partes[0]
                    senha = partes[1]
                    pagina = partes[2]
                    empresa = partes[3] if len(partes) > 3 else ""
                    
                    senhas[usuario] = {
                        "senha": senha,
                        "pagina": pagina,
                        "empresa": empresa
                    }
                else:
                    logging.warning(f"Linha inválida no senhas.txt: {line}")
    except Exception as e:
        logging.error(f"Erro ao ler senhas.txt: {str(e)}")
    return senhas

def salvar_senhas(senhas):
    try:
        with open(SENHAS_FILE, "w", encoding='utf-8') as f:
            for usuario, dados in senhas.items():
                linha = f"{usuario}%{dados['senha']}%{dados['pagina']}%{dados.get('empresa', '')}\n"
                f.write(linha)
    except Exception as e:
        logging.error(f"Erro ao salvar senhas.txt: {str(e)}")

def registrar_log(usuario, tipo_acao, ip=None):
    try:
        with app.app_context():
            novo_registro = AuditoriaAcesso(
                usuario=usuario,
                tipo_acao=tipo_acao,
                ip=ip,
                data_hora=datetime.utcnow()
            )
            db.session.add(novo_registro)
            db.session.commit()
            return True
    except Exception as e:
        print(f"ERRO ao registrar log: {str(e)}")
        db.session.rollback()
        return False
    
def validar_usuario(usuario):
    if not usuario or len(usuario) < 3:
        return False, "O usuário deve ter pelo menos 3 caracteres."
    if not re.match(r'^[a-zA-Z0-9._-]+$', usuario):
        return False, "O usuário só pode conter letras, números, pontos, hífens ou sublinhados."
    if '%' in usuario:
        return False, "O usuário não pode conter o caractere '%'."
    return True, ""

def validar_senha(senha):
    if len(senha) < 6:
        return False, "A senha deve ter pelo menos 6 caracteres."
    if not re.search(r"[A-Z]", senha):
        return False, "A senha deve conter pelo menos uma letra maiúscula."
    if not re.search(r"[0-9]", senha):
        return False, "A senha deve conter pelo menos um número."
    if not re.search(r"[\W_]", senha):
        return False, "A senha deve conter pelo menos um caractere especial."
    return True, ""

# Registrar funções no jinja_env.globals
app.jinja_env.globals.update(
    ler_senhas=ler_senhas,
    salvar_senhas=salvar_senhas,
    registrar_log=registrar_log,
    validar_usuario=validar_usuario,
    validar_senha=validar_senha,
    Kanban=Kanban,
    AuditoriaAcesso=AuditoriaAcesso,
    db=db
)

# Blueprint para rotas
routes_bp = Blueprint('routes_bp', __name__)

@routes_bp.before_request
def verificar_tempo_inatividade():
    if request.endpoint in ['routes_bp.login', 'static']:
        return
    
    if 'usuario' in session:
        agora = datetime.now()
        ultima_atividade = session.get('ultima_atividade')
        
        if ultima_atividade:
            ultima_atividade = datetime.strptime(ultima_atividade, '%Y-%m-%d %H:%M:%S.%f')
            if agora - ultima_atividade > timedelta(minutes=30):
                usuario = session.get('usuario')
                registrar_log(usuario, 'logout (inatividade)', request.remote_addr)
                session.clear()
                flash('Você foi desconectado por inatividade.', 'warning')
                return redirect(url_for('routes_bp.login'))
        
        session['ultima_atividade'] = str(agora)

@routes_bp.route('/', methods=['GET'])
def home():
    return redirect(url_for('routes_bp.login'))

@routes_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        usuario_completo = request.form.get('usuario', '').strip()
        senha = request.form.get('senha', '').strip()
        
        senhas = ler_senhas()
        
        if usuario_completo in senhas and senha == senhas[usuario_completo]["senha"]:
            usuario_real = usuario_completo.split('%')[0]
            
            session['usuario'] = usuario_real
            session['ultima_atividade'] = str(datetime.now())
            registrar_log(usuario_real, 'login', request.remote_addr)
            logging.info(f'Usuário {usuario_real} autenticado com sucesso.')
            
            pagina_destino = senhas[usuario_completo]["pagina"]
            pagina_destino = pagina_destino.replace('.html', '')
            
            # Rotas válidas
            rotas_validas = ['menu_master', 'dashboard', 'kanban', 'registros_acesso', 'senhas']
            
            if pagina_destino in rotas_validas:
                return redirect(url_for(f'routes_bp.{pagina_destino}'))
            else:
                return redirect(url_for('routes_bp.menu_master'))
        else:
            flash('Usuário ou senha incorretos.', 'error')
    return render_template('login.html')

@routes_bp.route('/logout', methods=['GET'])
def logout():
    usuario = session.get('usuario')
    if usuario:
        registrar_log(usuario, 'logout', request.remote_addr)
        session.clear()
    return redirect(url_for('routes_bp.login'))

@routes_bp.route('/senhas', methods=['GET'])
def listar_senhas():
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))
    senhas = ler_senhas()
    return render_template('senhas.html', senhas=senhas)

@routes_bp.route('/adicionar_senha', methods=['POST'])
def adicionar_senha():
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))

    try:
        usuario = request.form['usuario'].strip()
        senha = request.form['senha'].strip()
        pagina = request.form['pagina']
        pagina_personalizada = request.form.get('pagina_personalizada', '').strip()
        empresa = request.form.get('empresa', '').strip()

        for campo_nome, campo_valor in [("Usuário", usuario), ("Senha", senha), 
                                      ("Página personalizada", pagina_personalizada),
                                      ("Empresa", empresa)]:
            if "%" in campo_valor:
                flash(f'O campo "{campo_nome}" não pode conter o caractere "%".', 'error')
                return redirect(url_for('routes_bp.listar_senhas'))

        is_valid_usuario, msg_usuario = validar_usuario(usuario)
        if not is_valid_usuario:
            flash(msg_usuario, 'error')
            return redirect(url_for('routes_bp.listar_senhas'))

        is_valid_senha, msg_senha = validar_senha(senha)
        if not is_valid_senha:
            flash(msg_senha, 'error')
            return redirect(url_for('routes_bp.listar_senhas'))

        if not pagina:
            flash('O campo página é obrigatório.', 'error')
            return redirect(url_for('routes_bp.listar_senhas'))

        if pagina == 'outro':
            if not pagina_personalizada:
                flash('Página personalizada é obrigatória quando "outro" é selecionado.', 'error')
                return redirect(url_for('routes_bp.listar_senhas'))
            if not pagina_personalizada.endswith('.html'):
                flash('A página personalizada deve terminar com ".html".', 'error')
                return redirect(url_for('routes_bp.listar_senhas'))
            pagina = pagina_personalizada

        senhas = ler_senhas()
        if usuario in senhas:
            flash('Usuário já existe.', 'error')
            return redirect(url_for('routes_bp.listar_senhas'))

        senhas[usuario] = {
            "senha": senha,
            "pagina": pagina,
            "empresa": empresa
        }

        salvar_senhas(senhas)
        flash('Senha adicionada com sucesso.', 'success')
        return redirect(url_for('routes_bp.listar_senhas'))

    except Exception as e:
        flash('Erro ao adicionar senha.', 'error')
        return redirect(url_for('routes_bp.listar_senhas'))

@routes_bp.route('/excluir_senha/<usuario>', methods=['POST'])
def excluir_senha(usuario):
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))
    
    try:
        senhas = ler_senhas()
        if usuario in senhas:
            del senhas[usuario]
            salvar_senhas(senhas)
            flash(f'Senha para {usuario} excluída com sucesso.', 'success')
        else:
            flash(f'Usuário {usuario} não encontrado.', 'error')
        return redirect(url_for('routes_bp.listar_senhas'))
    except Exception as e:
        flash('Erro ao excluir senha.', 'error')
        return redirect(url_for('routes_bp.listar_senhas'))

@routes_bp.route('/editar_senha/<usuario>', methods=['POST'])
def editar_senha(usuario):
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))
    
    try:
        nova_senha = request.form.get('senha', '').strip()
        nova_pagina = request.form.get('pagina', '').strip()
        pagina_personalizada = request.form.get('pagina_personalizada', '').strip()
        nova_empresa = request.form.get('empresa', '').strip()
        
        if not all([nova_senha, nova_pagina, nova_empresa]):
            flash('Todos os campos são obrigatórios!', 'error')
            return redirect(url_for('routes_bp.listar_senhas'))
        
        if nova_pagina == 'outro':
            if not pagina_personalizada:
                flash('Página personalizada é obrigatória!', 'error')
                return redirect(url_for('routes_bp.listar_senhas'))
            if not pagina_personalizada.endswith('.html'):
                flash('A página personalizada deve terminar com ".html".', 'error')
                return redirect(url_for('routes_bp.listar_senhas'))
            nova_pagina = pagina_personalizada
        
        is_valid_senha, msg_senha = validar_senha(nova_senha)
        if not is_valid_senha:
            flash(msg_senha, 'error')
            return redirect(url_for('routes_bp.listar_senhas'))
        
        senhas = ler_senhas()
        
        if usuario not in senhas:
            flash(f'Usuário {usuario} não encontrado!', 'error')
            return redirect(url_for('routes_bp.listar_senhas'))
        
        senhas[usuario]['senha'] = nova_senha
        senhas[usuario]['pagina'] = nova_pagina
        senhas[usuario]['empresa'] = nova_empresa
        
        salvar_senhas(senhas)
        registrar_log(session['usuario'], f'editar_senha_{usuario}', request.remote_addr)
        
        flash(f'Senha do usuário {usuario} atualizada com sucesso!', 'success')
        
    except Exception as e:
        logging.error(f"Erro ao editar senha: {str(e)}")
        flash(f'Erro ao atualizar senha: {str(e)}', 'error')
    
    return redirect(url_for('routes_bp.listar_senhas'))

@routes_bp.route('/menu_master', methods=['GET'])
def menu_master():
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))
    return render_template('menu_master.html')

@routes_bp.route('/dashboard', methods=['GET'])
def dashboard():
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))
    return render_template('dashboard.html')

@routes_bp.route('/kanban', methods=['GET'])
def kanban():
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))
    return render_template('kanban.html')

@routes_bp.route('/tasks', methods=['GET'])
def get_tasks():
    tasks = Kanban.query.all()
    return jsonify({
        'tasks': [{'id': t.id, 'task_name': t.task_name, 'status': t.status} for t in tasks]
    })

@routes_bp.route('/tasks', methods=['POST'])
def add_task():
    data = request.get_json()
    if not data or 'task_name' not in data or 'status' not in data:
        return jsonify({'message': 'Task name and status are required'}), 400
    
    valid_statuses = ['A Fazer', 'Em Progresso', 'Concluído']
    if data['status'] not in valid_statuses:
        return jsonify({'message': 'Invalid status'}), 400
    
    task = Kanban(task_name=data['task_name'], status=data['status'])
    db.session.add(task)
    db.session.commit()
    return jsonify({'message': 'Task added successfully'}), 201

@routes_bp.route('/tasks/<int:id>', methods=['PUT'])
def update_task(id):
    data = request.get_json()
    if not data or 'status' not in data:
        return jsonify({'message': 'Status is required'}), 400
    
    valid_statuses = ['A Fazer', 'Em Progresso', 'Concluído']
    if data['status'] not in valid_statuses:
        return jsonify({'message': 'Invalid status'}), 400
    
    task = Kanban.query.get_or_404(id)
    task.status = data['status']
    db.session.commit()
    return jsonify({'message': 'Task updated successfully'})

@routes_bp.route('/tasks/<int:id>', methods=['DELETE'])
def delete_task(id):
    task = Kanban.query.get_or_404(id)
    db.session.delete(task)
    db.session.commit()
    return jsonify({'message': 'Task deleted successfully'})

@routes_bp.route('/registros_acesso', methods=['GET'])
def registros_acesso():
    if 'usuario' not in session:
        return redirect(url_for('routes_bp.login'))
    
    page = request.args.get('page', 1, type=int)
    per_page = 20
    
    usuario = request.args.get('usuario')
    data_inicio = request.args.get('data_inicio')
    data_fim = request.args.get('data_fim')
    
    query = AuditoriaAcesso.query
    
    if usuario:
        query = query.filter(AuditoriaAcesso.usuario.ilike(f'%{usuario}%'))
    if data_inicio:
        query = query.filter(AuditoriaAcesso.data_hora >= data_inicio)
    if data_fim:
        data_fim_ajustada = datetime.strptime(data_fim, '%Y-%m-%d') + timedelta(days=1)
        query = query.filter(AuditoriaAcesso.data_hora <= data_fim_ajustada)
    
    registros = query.order_by(AuditoriaAcesso.data_hora.desc()).paginate(
        page=page, 
        per_page=per_page, 
        error_out=False
    )
    
    return render_template('registros_acesso.html', 
                      registros=registros,
                      usuario_filtro=usuario,
                      data_inicio_filtro=data_inicio,
                      data_fim_filtro=data_fim)

@routes_bp.route('/recuperar_senha', methods=['GET', 'POST'])
def recuperar_senha():
    """Rota simples de recuperação de senha"""
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        flash('Função de recuperação de senha em desenvolvimento. Entre em contato com o administrador.', 'info')
        return redirect(url_for('routes_bp.login'))
    
    return render_template('recuperar_senha.html')

# Registrar o Blueprint
app.register_blueprint(routes_bp)

# Inicialização do banco de dados
def init_db():
    with app.app_context():
        db.create_all()
        logging.info("Banco de dados inicializado com sucesso!")

if __name__ == '__main__':
    with app.app_context():
        if not os.path.exists(DATABASE):
            print("Criando banco de dados...")
            init_db()
        else:
            db.create_all()
        
        # Verificação das tabelas
        from sqlalchemy import inspect
        inspector = inspect(db.engine)
        
        print("=" * 60)
        print("VERIFICAÇÃO DO BANCO DE DADOS")
        print("=" * 60)
        
        tabelas_esperadas = ['Kanban', 'AuditoriaAcesso']
        for tabela in tabelas_esperadas:
            if tabela in inspector.get_table_names():
                print(f"✓ Tabela '{tabela}' encontrada")
            else:
                print(f"✗ Tabela '{tabela}' NÃO encontrada")
        
        print("=" * 60)
        print("Sistema pronto para uso!")
        print("Acesse: http://localhost:5000")
        print("Pressione Ctrl+C para parar o servidor")
        print("=" * 60)
    
    app.run(debug=True, host='0.0.0.0', port=5000)